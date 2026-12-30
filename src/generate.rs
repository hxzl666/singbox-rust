//! `sing-box generate` subcommands (pure Rust, official sing-box output format).
//!
//! # Completion status
//! Implemented subcommands:
//! - `uuid`: RFC 4122 UUID v4 (single line).
//! - `rand [--hex|--base64] <length>`: OS CSPRNG random bytes, lowercase hex or
//!   standard base64 with padding (default base64); flag accepted before or after length.
//! - `reality-keypair`: X25519 keypair, unclamped 32-byte raw private key + derived
//!   public key, base64url without padding (`PrivateKey: ...` / `PublicKey: ...`).
//! - `wg-keypair`: WireGuard X25519 keypair, clamped 32-byte private key + derived
//!   public key, standard base64 with padding (`PrivateKey: ...` / `PublicKey: ...`).
//! - `tls-keypair <server_name>`: self-signed X.509 certificate via `rcgen` (SAN
//!   includes `server_name`), PKCS#8 `PRIVATE KEY` PEM block followed by `CERTIFICATE` PEM block.
//! - `vapid-keypair`: NIST P-256 ECDSA keypair via `p256`, 32-byte private scalar and
//!   65-byte uncompressed public point (`0x04||X||Y`), base64url without padding.
//! - `ech-keypair <server_name>`: RFC 9849 `ECHConfigList` (version `0xfe0d`,
//!   KEM `0x0020` DHKEM(X25519,HKDF-SHA256), cipher suites `(0x0001,0x0001)`,
//!   `(0x0001,0x0002)`, `(0x0001,0x0003)`, `maximum_name_length=0`,
//!   `public_name=server_name`, empty extensions) in `ECH CONFIGS` PEM (standard
//!   base64 with padding, 64-column wrap), followed by `ECH KEYS` PEM matching
//!   upstream sing-box v1.14.11 (`u16_len(priv) || u16_len(ech_config)`).
//!
//! # Unverified / Not implemented
//! - Optional flags such as `tls-keypair --months` or `ech-keypair --pq-signature-schemes-enabled`
//!   are not implemented (upstream sing-box v1.14.11 removed `--pq-signature-schemes-enabled`).
//! - No speculative/unverified extra subcommands are fabricated; unknown subcommands
//!   return an explicit error listing all available subcommands.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::elliptic_curve::sec1::ToSec1Point;
use rand::rngs::OsRng;
use rand::RngCore;

pub const SUBCOMMANDS: &[&str] = &[
    "uuid",
    "rand",
    "reality-keypair",
    "wg-keypair",
    "tls-keypair",
    "vapid-keypair",
    "ech-keypair",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandEncoding {
    Base64,
    Hex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPairOutput {
    pub private_key: String,
    pub public_key: String,
}

impl KeyPairOutput {
    pub fn format_lines(&self) -> String {
        format!(
            "PrivateKey: {}\nPublicKey: {}",
            self.private_key, self.public_key
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsKeyPairOutput {
    pub private_key_pem: String,
    pub certificate_pem: String,
}

impl TlsKeyPairOutput {
    pub fn format_pem(&self) -> String {
        format!(
            "{}\n{}",
            self.private_key_pem.trim_end(),
            self.certificate_pem.trim_end()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchKeyPairOutput {
    pub configs_der: Vec<u8>,
    pub private_key: [u8; 32],
    pub configs_pem: String,
    pub keys_pem: String,
}

impl EchKeyPairOutput {
    pub fn format_pem(&self) -> String {
        format!("{}\n{}", self.configs_pem, self.keys_pem)
    }
}

pub fn usage() -> String {
    [
        "Usage: sing-box generate <subcommand> [args]",
        "",
        "Available subcommands:",
        "  uuid                            Generate a random UUIDv4",
        "  rand [--hex|--base64] <length>  Generate random bytes (default: --base64)",
        "  reality-keypair                 Generate an X25519 keypair for REALITY",
        "  wg-keypair                      Generate an X25519 keypair for WireGuard",
        "  tls-keypair <server_name>       Generate a self-signed TLS key and certificate",
        "  vapid-keypair                   Generate a P-256 ECDSA keypair for VAPID",
        "  ech-keypair <server_name>       Generate an ECH config list and keypair",
    ]
    .join("\n")
}

/// Generate a random RFC 4122 UUID v4.
pub fn generate_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Generate `length` cryptographically secure random bytes encoded as hex or standard base64.
pub fn generate_rand(length: usize, encoding: RandEncoding) -> Result<String> {
    if length == 0 {
        return Err(anyhow!("rand: length must be a positive integer"));
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(length)
        .map_err(|e| anyhow!("rand: cannot allocate {length} bytes: {e}"))?;
    buf.resize(length, 0);
    OsRng.fill_bytes(&mut buf);
    Ok(match encoding {
        RandEncoding::Hex => hex::encode(&buf),
        RandEncoding::Base64 => STANDARD.encode(&buf),
    })
}

/// Generate a REALITY X25519 keypair: raw unclamped 32-byte private key + X25519 public key,
/// both encoded as base64url without padding.
pub fn generate_reality_keypair() -> KeyPairOutput {
    let mut priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut priv_bytes);
    // REALITY keeps the 32-byte private key unclamped; x25519 clamps internally during scalar mult.
    let pub_bytes = x25519_dalek::x25519(priv_bytes, x25519_dalek::X25519_BASEPOINT_BYTES);
    KeyPairOutput {
        private_key: URL_SAFE_NO_PAD.encode(priv_bytes),
        public_key: URL_SAFE_NO_PAD.encode(pub_bytes),
    }
}

/// Generate a WireGuard X25519 keypair: clamped 32-byte private key + X25519 public key,
/// both encoded as standard base64 with padding.
pub fn generate_wg_keypair() -> KeyPairOutput {
    let mut priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut priv_bytes);
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;
    let pub_bytes = x25519_dalek::x25519(priv_bytes, x25519_dalek::X25519_BASEPOINT_BYTES);
    KeyPairOutput {
        private_key: STANDARD.encode(priv_bytes),
        public_key: STANDARD.encode(pub_bytes),
    }
}

/// Generate a self-signed TLS private key and certificate (with `server_name` in SAN) using `rcgen`.
pub fn generate_tls_keypair(server_name: &str) -> Result<TlsKeyPairOutput> {
    if server_name.trim().is_empty() {
        return Err(anyhow!("tls-keypair: server_name must not be empty"));
    }
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| anyhow!("tls-keypair: key generation failed: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![server_name.to_string()])
        .map_err(|e| anyhow!("tls-keypair: invalid server_name '{server_name}': {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, server_name);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("tls-keypair: self-sign failed: {e}"))?;
    Ok(TlsKeyPairOutput {
        private_key_pem: key_pair.serialize_pem(),
        certificate_pem: cert.pem(),
    })
}

/// Generate a VAPID P-256 ECDSA keypair: 32-byte private scalar and 65-byte uncompressed
/// SEC1 public point (`0x04 || X || Y`), both encoded as base64url without padding.
pub fn generate_vapid_keypair() -> KeyPairOutput {
    let secret = loop {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        if let Ok(sk) = p256::SecretKey::from_slice(&raw) {
            break sk;
        }
    };
    let priv_bytes = secret.to_bytes();
    let pub_point = secret.public_key().to_sec1_point(false);
    let pub_bytes = pub_point.as_bytes();
    debug_assert_eq!(priv_bytes.len(), 32);
    debug_assert_eq!(pub_bytes.len(), 65);
    debug_assert_eq!(pub_bytes[0], 0x04);
    KeyPairOutput {
        private_key: URL_SAFE_NO_PAD.encode(priv_bytes),
        public_key: URL_SAFE_NO_PAD.encode(pub_bytes),
    }
}

fn encode_pem(label: &str, data: &[u8]) -> String {
    let b64 = STANDARD.encode(data);
    let mut out = String::with_capacity(label.len() * 2 + b64.len() + 32);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 output is valid ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----");
    out
}

/// Generate an ECH configuration list (RFC 9849, version `0xfe0d`) and X25519 keypair,
/// matching upstream sing-box v1.14.11 `common/tls/ech_shared.go::ECHKeygenDefault`.
pub fn generate_ech_keypair(server_name: &str) -> Result<EchKeyPairOutput> {
    if server_name.is_empty() {
        return Err(anyhow!("ech-keypair: server_name must not be empty"));
    }
    if server_name.len() > 255 {
        return Err(anyhow!(
            "ech-keypair: server_name length {} exceeds 255 bytes",
            server_name.len()
        ));
    }

    let mut priv_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut priv_bytes);
    let pub_bytes = x25519_dalek::x25519(priv_bytes, x25519_dalek::X25519_BASEPOINT_BYTES);

    let mut cid = [0u8; 1];
    OsRng.fill_bytes(&mut cid);
    let config_id = cid[0];

    // ECHConfigContents:
    //   config_id: u8
    //   kem_id: u16 = 0x0020 (DHKEM(X25519, HKDF-SHA256))
    //   public_key: u16 len (32) + 32 bytes X25519 public key
    //   cipher_suites: u16 len (12) + [(0x0001, 0x0001), (0x0001, 0x0002), (0x0001, 0x0003)]
    //   maximum_name_length: u8 = 0
    //   public_name: u8 len + server_name bytes
    //   extensions: u16 len = 0
    let mut contents = Vec::with_capacity(55 + server_name.len());
    contents.push(config_id);
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&(pub_bytes.len() as u16).to_be_bytes());
    contents.extend_from_slice(&pub_bytes);
    contents.extend_from_slice(&12u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0002u16.to_be_bytes()); // AES-256-GCM
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0003u16.to_be_bytes()); // ChaCha20Poly1305
    contents.push(0u8);
    contents.push(server_name.len() as u8);
    contents.extend_from_slice(server_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes());

    // ECHConfig = version (0xfe0d) + u16 length + contents
    let mut ech_config = Vec::with_capacity(4 + contents.len());
    ech_config.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    ech_config.extend_from_slice(&contents);

    // ECHConfigList = u16 total length + ECHConfig
    let mut configs_der = Vec::with_capacity(2 + ech_config.len());
    configs_der.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    configs_der.extend_from_slice(&ech_config);

    // Upstream sing-box ECH KEYS body: u16_len(priv_key) || priv_key || u16_len(ech_config) || ech_config
    let mut keys_der = Vec::with_capacity(2 + priv_bytes.len() + 2 + ech_config.len());
    keys_der.extend_from_slice(&(priv_bytes.len() as u16).to_be_bytes());
    keys_der.extend_from_slice(&priv_bytes);
    keys_der.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    keys_der.extend_from_slice(&ech_config);

    let configs_pem = encode_pem("ECH CONFIGS", &configs_der);
    let keys_pem = encode_pem("ECH KEYS", &keys_der);

    Ok(EchKeyPairOutput {
        configs_der,
        private_key: priv_bytes,
        configs_pem,
        keys_pem,
    })
}

fn parse_rand_args(args: &[String]) -> Result<(usize, RandEncoding)> {
    let mut encoding: Option<RandEncoding> = None;
    let mut length: Option<usize> = None;

    for arg in args {
        match arg.as_str() {
            "--hex" => {
                if encoding == Some(RandEncoding::Base64) {
                    return Err(anyhow!("rand: --hex and --base64 are mutually exclusive"));
                }
                encoding = Some(RandEncoding::Hex);
            }
            "--base64" => {
                if encoding == Some(RandEncoding::Hex) {
                    return Err(anyhow!("rand: --hex and --base64 are mutually exclusive"));
                }
                encoding = Some(RandEncoding::Base64);
            }
            s if s.starts_with('-') => {
                return Err(anyhow!("rand: unknown flag or invalid length '{s}'"));
            }
            s => {
                if length.is_some() {
                    return Err(anyhow!("rand: unexpected extra argument '{s}'"));
                }
                let parsed: usize = s.parse().map_err(|_| {
                    anyhow!("rand: invalid length '{s}': expected a positive integer")
                })?;
                if parsed == 0 {
                    return Err(anyhow!("rand: length must be a positive integer"));
                }
                length = Some(parsed);
            }
        }
    }

    let len = length.ok_or_else(|| {
        anyhow!("rand: missing required <length> argument (usage: generate rand [--hex|--base64] <length>)")
    })?;
    Ok((len, encoding.unwrap_or(RandEncoding::Base64)))
}

fn reject_extra_args(subcmd: &str, args: &[String]) -> Result<()> {
    if !args.is_empty() {
        return Err(anyhow!("{subcmd}: unexpected argument '{}'", args[0]));
    }
    Ok(())
}

fn require_single_server_name<'a>(subcmd: &str, args: &'a [String]) -> Result<&'a str> {
    match args {
        [] => Err(anyhow!("{subcmd}: missing required <server_name> argument")),
        [name] => Ok(name.as_str()),
        [_, extra, ..] => Err(anyhow!("{subcmd}: unexpected extra argument '{extra}'")),
    }
}

/// Pure dispatch function for `sing-box generate <args...>`, returning the text to print.
pub fn execute(args: &[String]) -> Result<String> {
    let Some(subcmd) = args.first().map(|s| s.as_str()) else {
        return Ok(usage());
    };
    let rest = &args[1..];
    match subcmd {
        "-h" | "--help" | "help" => Ok(usage()),
        "uuid" => {
            reject_extra_args("uuid", rest)?;
            Ok(generate_uuid())
        }
        "rand" => {
            let (len, enc) = parse_rand_args(rest)?;
            generate_rand(len, enc)
        }
        "reality-keypair" => {
            reject_extra_args("reality-keypair", rest)?;
            Ok(generate_reality_keypair().format_lines())
        }
        "wg-keypair" => {
            reject_extra_args("wg-keypair", rest)?;
            Ok(generate_wg_keypair().format_lines())
        }
        "tls-keypair" => {
            let server_name = require_single_server_name("tls-keypair", rest)?;
            Ok(generate_tls_keypair(server_name)?.format_pem())
        }
        "vapid-keypair" => {
            reject_extra_args("vapid-keypair", rest)?;
            Ok(generate_vapid_keypair().format_lines())
        }
        "ech-keypair" => {
            let server_name = require_single_server_name("ech-keypair", rest)?;
            Ok(generate_ech_keypair(server_name)?.format_pem())
        }
        other => Err(anyhow!(
            "unknown generate subcommand: {other}\nAvailable subcommands: {}",
            SUBCOMMANDS.join(", ")
        )),
    }
}

/// CLI entrypoint for `sing-box generate`: executes and prints output to stdout.
pub fn run(args: &[String]) -> Result<()> {
    let out = execute(args)?;
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_util::parse_pem;

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_uuid_v4() {
        let s = generate_uuid();
        let parsed = uuid::Uuid::parse_str(&s).expect("valid UUID");
        assert_eq!(parsed.get_version_num(), 4);
        assert_eq!(s.lines().count(), 1);
    }

    #[test]
    fn test_rand_hex_and_base64() {
        for n in [1usize, 8, 16, 32] {
            let h = generate_rand(n, RandEncoding::Hex).expect("rand hex");
            assert_eq!(h.len(), 2 * n);
            assert!(h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
            assert_eq!(hex::decode(&h).expect("decode hex").len(), n);

            let b = generate_rand(n, RandEncoding::Base64).expect("rand base64");
            let decoded = STANDARD.decode(&b).expect("decode standard base64");
            assert_eq!(decoded.len(), n);
        }

        // Zero length must fail.
        assert!(generate_rand(0, RandEncoding::Hex).is_err());
        assert!(generate_rand(0, RandEncoding::Base64).is_err());

        // CLI flag order: flag before or after length, and default base64.
        let out_before = execute(&args(&["rand", "--hex", "8"])).unwrap();
        assert_eq!(out_before.len(), 16);
        let out_after = execute(&args(&["rand", "8", "--hex"])).unwrap();
        assert_eq!(out_after.len(), 16);
        let out_b64_after = execute(&args(&["rand", "8", "--base64"])).unwrap();
        assert_eq!(STANDARD.decode(&out_b64_after).unwrap().len(), 8);
        let out_default = execute(&args(&["rand", "12"])).unwrap();
        assert_eq!(STANDARD.decode(&out_default).unwrap().len(), 12);

        // Error cases.
        assert!(execute(&args(&["rand"])).is_err());
        assert!(execute(&args(&["rand", "--hex"])).is_err());
        assert!(execute(&args(&["rand", "0"])).is_err());
        assert!(execute(&args(&["rand", "-5"])).is_err());
        assert!(execute(&args(&["rand", "abc"])).is_err());
        assert!(execute(&args(&["rand", "--hex", "--base64", "8"])).is_err());
    }

    #[test]
    fn test_reality_keypair() {
        let kp = generate_reality_keypair();
        assert!(!kp.private_key.contains('='));
        assert!(!kp.public_key.contains('='));

        let priv_bytes = URL_SAFE_NO_PAD
            .decode(&kp.private_key)
            .expect("decode reality private key");
        let pub_bytes = URL_SAFE_NO_PAD
            .decode(&kp.public_key)
            .expect("decode reality public key");
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);

        let priv_arr: [u8; 32] = priv_bytes.try_into().unwrap();
        let derived = x25519_dalek::x25519(priv_arr, x25519_dalek::X25519_BASEPOINT_BYTES);
        assert_eq!(derived.as_slice(), pub_bytes.as_slice());

        // Also cross-check against StaticSecret/PublicKey API.
        let sk = x25519_dalek::StaticSecret::from(priv_arr);
        let pk = x25519_dalek::PublicKey::from(&sk);
        assert_eq!(pk.as_bytes().as_slice(), pub_bytes.as_slice());

        let formatted = kp.format_lines();
        let lines: Vec<&str> = formatted.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("PrivateKey: "));
        assert!(lines[1].starts_with("PublicKey: "));
    }

    #[test]
    fn test_wg_keypair() {
        let kp = generate_wg_keypair();
        assert_eq!(kp.private_key.len(), 44);
        assert_eq!(kp.public_key.len(), 44);
        assert!(kp.private_key.ends_with('='));
        assert!(kp.public_key.ends_with('='));

        let priv_bytes = STANDARD
            .decode(&kp.private_key)
            .expect("decode wg private key");
        let pub_bytes = STANDARD
            .decode(&kp.public_key)
            .expect("decode wg public key");
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);

        // Verify RFC 7748 / WireGuard clamping bits.
        assert_eq!(priv_bytes[0] & 0b0000_0111, 0);
        assert_eq!(priv_bytes[31] & 0b1000_0000, 0);
        assert_eq!(priv_bytes[31] & 0b0100_0000, 64);

        let priv_arr: [u8; 32] = priv_bytes.try_into().unwrap();
        let derived = x25519_dalek::x25519(priv_arr, x25519_dalek::X25519_BASEPOINT_BYTES);
        assert_eq!(derived.as_slice(), pub_bytes.as_slice());

        let formatted = kp.format_lines();
        let lines: Vec<&str> = formatted.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("PrivateKey: "));
        assert!(lines[1].starts_with("PublicKey: "));
    }

    #[test]
    fn test_tls_keypair() {
        let server_name = "test.example.org";
        let out = generate_tls_keypair(server_name).expect("tls-keypair");
        let pem = out.format_pem();

        let priv_pos = pem
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("PRIVATE KEY block");
        let cert_pos = pem
            .find("-----BEGIN CERTIFICATE-----")
            .expect("CERTIFICATE block");
        assert!(priv_pos < cert_pos, "PRIVATE KEY must precede CERTIFICATE");

        let blocks = parse_pem(&pem);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].0, "PRIVATE KEY");
        assert_eq!(blocks[1].0, "CERTIFICATE");
        assert!(!blocks[0].1.is_empty());
        assert!(!blocks[1].1.is_empty());

        // Verify certificate DER contains the SAN server_name bytes.
        let cert_der = &blocks[1].1;
        assert!(
            cert_der
                .windows(server_name.len())
                .any(|w| w == server_name.as_bytes()),
            "certificate DER should contain SAN server_name"
        );

        // Verify rustls accepts the generated cert + key pair as a server cert.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(crate::tls_util::ring_provider());
        let cert_obj = rustls::pki_types::CertificateDer::from(blocks[1].1.clone());
        let key_obj = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(blocks[0].1.clone()),
        );
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_obj], key_obj)
            .expect("rustls must accept generated cert+key");

        // Missing / empty server_name must error.
        assert!(generate_tls_keypair("").is_err());
        assert!(execute(&args(&["tls-keypair"])).is_err());
    }

    #[test]
    fn test_vapid_keypair() {
        let kp = generate_vapid_keypair();
        assert!(!kp.private_key.contains('='));
        assert!(!kp.public_key.contains('='));

        let priv_bytes = URL_SAFE_NO_PAD
            .decode(&kp.private_key)
            .expect("decode vapid private key");
        let pub_bytes = URL_SAFE_NO_PAD
            .decode(&kp.public_key)
            .expect("decode vapid public key");
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);

        let sk = p256::SecretKey::from_slice(&priv_bytes).expect("valid P-256 secret scalar");
        let derived_pub = sk.public_key().to_sec1_point(false);
        assert_eq!(derived_pub.as_bytes(), pub_bytes.as_slice());

        let formatted = kp.format_lines();
        let lines: Vec<&str> = formatted.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("PrivateKey: "));
        assert!(lines[1].starts_with("PublicKey: "));
    }

    #[test]
    fn test_ech_keypair() {
        let server_name = "public.example.com";
        let out = generate_ech_keypair(server_name).expect("ech-keypair");
        let pem = out.format_pem();

        let cfg_pos = pem
            .find("-----BEGIN ECH CONFIGS-----")
            .expect("ECH CONFIGS block");
        let key_pos = pem
            .find("-----BEGIN ECH KEYS-----")
            .expect("ECH KEYS block");
        assert!(cfg_pos < key_pos);

        // Verify 64-column wrapping inside PEM blocks.
        for line in pem.lines() {
            if !line.starts_with("-----") {
                assert!(
                    line.len() <= 64,
                    "PEM line exceeds 64 columns: {}",
                    line.len()
                );
            }
        }

        let blocks = parse_pem(&pem);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].0, "ECH CONFIGS");
        assert_eq!(blocks[1].0, "ECH KEYS");

        // Parse ECHConfigList wire format.
        let list = &blocks[0].1;
        assert_eq!(list.as_slice(), out.configs_der.as_slice());
        let total_len = u16::from_be_bytes([list[0], list[1]]) as usize;
        assert_eq!(total_len + 2, list.len());

        let cfg = &list[2..];
        let version = u16::from_be_bytes([cfg[0], cfg[1]]);
        assert_eq!(version, 0xfe0d);
        let contents_len = u16::from_be_bytes([cfg[2], cfg[3]]) as usize;
        assert_eq!(contents_len + 4, cfg.len());

        let c = &cfg[4..];
        let mut idx = 0;
        let _config_id = c[idx];
        idx += 1;

        let kem_id = u16::from_be_bytes([c[idx], c[idx + 1]]);
        assert_eq!(kem_id, 0x0020);
        idx += 2;

        let pk_len = u16::from_be_bytes([c[idx], c[idx + 1]]) as usize;
        assert_eq!(pk_len, 32);
        idx += 2;
        let pk_bytes = &c[idx..idx + pk_len];
        idx += pk_len;

        let cs_len = u16::from_be_bytes([c[idx], c[idx + 1]]) as usize;
        assert_eq!(cs_len, 12);
        idx += 2;
        assert_eq!(
            &c[idx..idx + 12],
            &[0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03]
        );
        idx += 12;

        let max_name_len = c[idx];
        assert_eq!(max_name_len, 0);
        idx += 1;

        let name_len = c[idx] as usize;
        idx += 1;
        let parsed_name = std::str::from_utf8(&c[idx..idx + name_len]).unwrap();
        assert_eq!(parsed_name, server_name);
        idx += name_len;

        let ext_len = u16::from_be_bytes([c[idx], c[idx + 1]]);
        assert_eq!(ext_len, 0);
        idx += 2;
        assert_eq!(idx, c.len());

        // Verify ECH KEYS decodes using upstream UnmarshalECHKeys wire format
        // (`u16_len(priv) || u16_len(ech_config)`) and matches the public key in ECHConfig.
        let parsed_keys = crate::ech::parse_ech_keys_pem(&out.keys_pem).expect("parse ECH KEYS");
        assert_eq!(parsed_keys.len(), 1);
        assert_eq!(parsed_keys[0].private_key.len(), 32);
        assert_eq!(parsed_keys[0].config.as_slice(), cfg);
        let key_arr: [u8; 32] = parsed_keys[0].private_key.clone().try_into().unwrap();
        let derived_pk = x25519_dalek::x25519(key_arr, x25519_dalek::X25519_BASEPOINT_BYTES);
        assert_eq!(derived_pk.as_slice(), pk_bytes);
        // Also verify rustls EchConfig parses our generated ECHConfigList.
        crate::ech::parse_ech_config_list(&out.configs_der).expect("rustls EchConfig");

        // Missing / empty / oversized server_name must error.
        assert!(generate_ech_keypair("").is_err());
        assert!(generate_ech_keypair(&"a".repeat(256)).is_err());
        assert!(execute(&args(&["ech-keypair"])).is_err());
    }

    #[test]
    fn test_cli_help_and_unknown_subcommand() {
        for help_args in [&[][..], &["-h"][..], &["--help"][..]] {
            let out = execute(&args(help_args)).expect("help succeeds");
            for sub in SUBCOMMANDS {
                assert!(out.contains(sub), "usage must list {sub}");
            }
        }

        let err = execute(&args(&["nonexistent"])).unwrap_err().to_string();
        assert!(err.contains("nonexistent"));
        for sub in SUBCOMMANDS {
            assert!(
                err.contains(sub),
                "error must list available subcommand {sub}"
            );
        }
    }
}
