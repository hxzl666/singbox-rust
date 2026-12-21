use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::cursor::{ObjectCursor, join_key, parse_duration_secs, parse_duration_us};
use crate::diag::{Diagnostics, ErrorCode};
use crate::outbounds::OutboundRegistry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsContext {
    VlessVmess,
    Trojan,
    Hysteria2,
    Tuic,
    Http,
    XhttpDownload,
    AnyTls,
    Naive,
    ShadowTls,
    Masque,
}

impl TlsContext {
    fn sni_key(self) -> &'static str {
        match self {
            TlsContext::VlessVmess | TlsContext::XhttpDownload => "servername",
            TlsContext::Trojan
            | TlsContext::Hysteria2
            | TlsContext::Tuic
            | TlsContext::Http
            | TlsContext::AnyTls
            | TlsContext::Naive
            | TlsContext::ShadowTls
            | TlsContext::Masque => "sni",
        }
    }

    fn allows_reality(self) -> bool {
        matches!(
            self,
            TlsContext::VlessVmess | TlsContext::Trojan | TlsContext::XhttpDownload
        )
    }

    fn allows_disable_sni(self) -> bool {
        matches!(self, TlsContext::Tuic)
    }

    fn is_plain_tls_only(self) -> bool {
        matches!(self, TlsContext::Http)
    }

    fn requires_tls(self) -> bool {
        matches!(
            self,
            TlsContext::Hysteria2 | TlsContext::Tuic | TlsContext::Naive | TlsContext::ShadowTls
        )
    }
}

pub const SUPPORTED_UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "chrome120",
    "firefox120",
    "safari16",
];

#[derive(Clone, Debug, Default)]
pub struct ParsedTls {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Option<Vec<String>>,
    pub certificate: Option<String>,
    pub client_fingerprint: Option<String>,
    pub reality: Option<Map<String, Value>>,
    pub ech: Option<Map<String, Value>>,
    pub disable_sni: bool,
}

/// Read a PEM/static-key file referenced by a `*_path` config field.
///
/// Path policy (P1-R2; threat model in README/SPEC §10): the config author is
/// trusted for the *content* they could equally inline, but a downloaded /
/// third-party config must not silently read outside the working directory.
/// - Relative paths are canonicalized and must stay under the canonicalized
///   `base_dir` (`-D`, default cwd): `..` traversal and symlink escapes are
///   rejected for every caller (OpenVPN and TLS `certificate_path` alike).
/// - Absolute paths are an explicit, visible choice in the config text (the
///   upstream sing-box/mihomo convention, needed for e.g. `/etc/ssl/...`
///   deployments) and are allowed, but for OpenVPN fields the caller passes
///   `notices` so an absolute path resolving outside `base_dir` is surfaced
///   as a non-silent `check`/`run` notice. Content is only inlined into the
///   engine config; diagnostics never echo file contents.
///
/// The file is opened once and validated on the opened fd (regular file,
/// 1 MiB cap, bounded read, UTF-8), so there is no metadata/read TOCTOU
/// window in which a FIFO/device/oversized file can be swapped in.
pub fn read_pem_file(
    path_str: &str,
    base_dir: &Path,
    diag_path: &str,
    diags: &mut Diagnostics,
) -> Option<String> {
    read_pem_file_noticed(path_str, base_dir, diag_path, None, diags)
}

/// [`read_pem_file`] plus a notice when an absolute path resolves outside
/// `base_dir` (OpenVPN `*_path` fields).
pub fn read_pem_file_noticed(
    path_str: &str,
    base_dir: &Path,
    diag_path: &str,
    notices: Option<&mut Vec<String>>,
    diags: &mut Diagnostics,
) -> Option<String> {
    use std::io::Read as _;

    const MAX_PEM_BYTES: u64 = 1024 * 1024;
    let given = Path::new(path_str);
    let is_absolute = given.is_absolute();
    let joined = if is_absolute {
        given.to_path_buf()
    } else {
        base_dir.join(given)
    };
    let canonical_base = base_dir.canonicalize().unwrap_or_else(|_| {
        std::path::absolute(base_dir).unwrap_or_else(|_| base_dir.to_path_buf())
    });
    let resolved = match joined.canonicalize() {
        Ok(p) => p,
        Err(err) => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("cannot read PEM file \"{path_str}\": {err}"),
            );
            return None;
        }
    };
    if !resolved.starts_with(&canonical_base) {
        if !is_absolute {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!(
                    "PEM path \"{path_str}\" resolves outside the -D working directory; relative *_path values are confined to it (use an explicit absolute path if that is intended)"
                ),
            );
            return None;
        }
        if let Some(notices) = notices {
            notices.push(format!(
                "{diag_path}: absolute *_path \"{path_str}\" resolves outside the -D working directory and was read and inlined; only run configs you trust"
            ));
        }
    }
    // O_NONBLOCK so opening a FIFO cannot hang `check` before the fstat
    // regular-file check below rejects it (harmless for regular files).
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = match open_opts.open(&resolved) {
        Ok(f) => f,
        Err(err) => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("cannot read PEM file \"{path_str}\": {err}"),
            );
            return None;
        }
    };
    match file.metadata() {
        Ok(meta) if !meta.is_file() => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("PEM path \"{path_str}\" is not a regular file"),
            );
            return None;
        }
        Ok(meta) if meta.len() > MAX_PEM_BYTES => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("PEM file \"{path_str}\" exceeds the 1 MiB limit"),
            );
            return None;
        }
        Ok(_) => {}
        Err(err) => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("cannot read PEM file \"{path_str}\": {err}"),
            );
            return None;
        }
    }
    let mut buf = Vec::new();
    if let Err(err) = file.by_ref().take(MAX_PEM_BYTES + 1).read_to_end(&mut buf) {
        diags.push(
            diag_path,
            ErrorCode::InvalidValue,
            format!("cannot read PEM file \"{path_str}\": {err}"),
        );
        return None;
    }
    if buf.len() as u64 > MAX_PEM_BYTES {
        diags.push(
            diag_path,
            ErrorCode::InvalidValue,
            format!("PEM file \"{path_str}\" exceeds the 1 MiB limit"),
        );
        return None;
    }
    match String::from_utf8(buf) {
        Ok(pem) if !pem.trim().is_empty() => Some(pem),
        Ok(_) => {
            diags.push(diag_path, ErrorCode::InvalidValue, "PEM file is empty");
            None
        }
        Err(_) => {
            diags.push(
                diag_path,
                ErrorCode::InvalidValue,
                format!("PEM file \"{path_str}\" is not valid UTF-8"),
            );
            None
        }
    }
}

pub fn parse_tls(
    mut cur: ObjectCursor<'_>,
    ctx: TlsContext,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> ParsedTls {
    let mut out = ParsedTls::default();

    let enabled = cur.opt_bool("enabled", diags).unwrap_or(false);
    out.enabled = enabled;

    if ctx.requires_tls() && !enabled {
        diags.push(
            cur.child_path("enabled"),
            ErrorCode::EngineUnsupported,
            "this outbound protocol requires tls.enabled: true in Concord",
        );
    }

    // Explicitly rejected security-relevant TLS fields
    cur.reject_unsupported(
        "min_version",
        "tls.min_version is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "max_version",
        "tls.max_version is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "cipher_suites",
        "tls.cipher_suites is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "curve_preferences",
        "tls.curve_preferences is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "fragment",
        "tls.fragment is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "fragment_fallback_delay",
        "tls.fragment_fallback_delay is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "record_fragment",
        "tls.record_fragment is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "kernel_tx",
        "tls.kernel_tx is not supported in Concord",
        diags,
    );
    cur.reject_unsupported(
        "kernel_rx",
        "tls.kernel_rx is not supported in Concord",
        diags,
    );

    if let Some(disable_sni) = cur.opt_bool("disable_sni", diags) {
        if disable_sni {
            if !enabled {
                diags.push(
                    cur.child_path("disable_sni"),
                    ErrorCode::Conflict,
                    "tls.disable_sni requires tls.enabled: true",
                );
            } else if !ctx.allows_disable_sni() {
                diags.push(
                    cur.child_path("disable_sni"),
                    ErrorCode::EngineUnsupported,
                    "tls.disable_sni: true is only supported on tuic outbounds in Concord",
                );
            }
        }
        out.disable_sni = disable_sni;
    }

    let server_name = cur.opt_str("server_name", diags);
    if !enabled && server_name.as_deref().is_some_and(|s| !s.is_empty()) {
        diags.push(
            cur.child_path("server_name"),
            ErrorCode::Conflict,
            "tls.server_name cannot be set when tls.enabled is false",
        );
    } else {
        out.server_name = server_name;
    }

    let insecure = cur.opt_bool("insecure", diags).unwrap_or(false);
    if !enabled && insecure {
        diags.push(
            cur.child_path("insecure"),
            ErrorCode::Conflict,
            "tls.insecure: true cannot be set when tls.enabled is false",
        );
    } else {
        out.insecure = insecure;
    }

    if let Some(alpn) = cur.opt_listable_str("alpn", diags) {
        if !alpn.is_empty() {
            if !enabled {
                diags.push(
                    cur.child_path("alpn"),
                    ErrorCode::Conflict,
                    "tls.alpn cannot be set when tls.enabled is false",
                );
            } else if ctx.is_plain_tls_only() {
                diags.push(
                    cur.child_path("alpn"),
                    ErrorCode::EngineUnsupported,
                    "Concord HTTP outbound dials plain TLS and does not support tls.alpn",
                );
            } else if matches!(ctx, TlsContext::Naive | TlsContext::Masque) {
                diags.push(
                    cur.child_path("alpn"),
                    ErrorCode::EngineUnsupported,
                    "this outbound negotiates ALPN internally and does not support custom tls.alpn",
                );
            } else {
                out.alpn = Some(alpn);
            }
        }
    }

    let cert_inline = cur.opt_listable_str("certificate", diags);
    let cert_path = cur.opt_str("certificate_path", diags);
    let has_cert_inline = cert_inline
        .as_ref()
        .is_some_and(|lines| !lines.join("\n").is_empty());
    let has_cert_path = cert_path.as_deref().is_some_and(|p| !p.is_empty());

    if has_cert_inline && has_cert_path {
        diags.push(
            cur.child_path("certificate_path"),
            ErrorCode::Conflict,
            "tls.certificate and tls.certificate_path cannot both be set",
        );
    } else if !enabled && (has_cert_inline || has_cert_path) {
        let field = if has_cert_inline {
            "certificate"
        } else {
            "certificate_path"
        };
        diags.push(
            cur.child_path(field),
            ErrorCode::Conflict,
            format!("tls.{field} cannot be set when tls.enabled is false"),
        );
    } else if matches!(ctx, TlsContext::Naive | TlsContext::Masque)
        && (has_cert_inline || has_cert_path)
    {
        let field = if has_cert_inline {
            "certificate"
        } else {
            "certificate_path"
        };
        diags.push(
            cur.child_path(field),
            ErrorCode::EngineUnsupported,
            "custom tls.certificate / certificate_path is not supported on this outbound in Concord",
        );
    } else if let Some(lines) = cert_inline {
        let joined = lines.join("\n");
        if !joined.is_empty() {
            out.certificate = Some(joined);
        }
    } else if let Some(path_str) = cert_path
        && !path_str.is_empty()
    {
        out.certificate = read_pem_file(
            &path_str,
            base_dir,
            &cur.child_path("certificate_path"),
            diags,
        );
    }

    let mut utls_enabled = false;
    if let Some(mut utls) = cur.opt_object("utls", diags) {
        let u_en = utls.opt_bool("enabled", diags).unwrap_or(false);
        let fp = utls.opt_str("fingerprint", diags).unwrap_or_default();
        utls.finish(diags);

        if u_en {
            if !enabled {
                diags.push(
                    cur.child_path("utls"),
                    ErrorCode::Conflict,
                    "tls.utls.enabled: true cannot be set when tls.enabled is false",
                );
            } else if ctx.is_plain_tls_only() {
                diags.push(
                    cur.child_path("utls"),
                    ErrorCode::EngineUnsupported,
                    "Concord HTTP outbound dials plain TLS and does not support tls.utls",
                );
            } else if matches!(ctx, TlsContext::Naive | TlsContext::Masque) {
                diags.push(
                    cur.child_path("utls"),
                    ErrorCode::EngineUnsupported,
                    "tls.utls is not supported on this outbound in Concord",
                );
            } else {
                utls_enabled = true;
                if fp.is_empty() {
                    diags.push(
                        join_key(&cur.child_path("utls"), "fingerprint"),
                        ErrorCode::MissingRequiredField,
                        "tls.utls.fingerprint is required when tls.utls.enabled is true",
                    );
                } else {
                    let lower = fp.to_ascii_lowercase();
                    if !SUPPORTED_UTLS_FINGERPRINTS.contains(&lower.as_str()) {
                        diags.push(
                            join_key(&cur.child_path("utls"), "fingerprint"),
                            ErrorCode::UnsupportedValue,
                            format!(
                                "unsupported uTLS fingerprint \"{fp}\"; supported: {}",
                                SUPPORTED_UTLS_FINGERPRINTS.join(", ")
                            ),
                        );
                    } else {
                        let mapped = if lower == "randomized" {
                            "random".to_owned()
                        } else {
                            lower
                        };
                        out.client_fingerprint = Some(mapped);
                    }
                }
            }
        }
    }

    if let Some(mut reality) = cur.opt_object("reality", diags) {
        let r_path = reality.path().to_owned();
        let r_en = reality.req_bool("enabled", diags).unwrap_or(false);
        let pub_key = reality.opt_str("public_key", diags).unwrap_or_default();
        let short_id = reality.opt_str("short_id", diags).unwrap_or_default();
        let pq = reality
            .opt_bool("support_x25519_mlkem768", diags)
            .unwrap_or(false);
        reality.finish(diags);

        if r_en {
            if !enabled {
                diags.push(
                    &r_path,
                    ErrorCode::Conflict,
                    "tls.reality.enabled requires tls.enabled: true",
                );
            } else if !ctx.allows_reality() {
                diags.push(
                    r_path,
                    ErrorCode::EngineUnsupported,
                    "tls.reality is only supported on vless, vmess, and trojan outbounds",
                );
            } else {
                if !utls_enabled || out.client_fingerprint.is_none() {
                    diags.push(
                        &r_path,
                        ErrorCode::Conflict,
                        "tls.reality.enabled requires tls.utls.enabled: true with a valid fingerprint",
                    );
                }
                if pub_key.is_empty() {
                    diags.push(
                        join_key(&r_path, "public_key"),
                        ErrorCode::MissingRequiredField,
                        "tls.reality.public_key is required when tls.reality.enabled is true",
                    );
                } else {
                    match URL_SAFE_NO_PAD.decode(pub_key.as_bytes()) {
                        Ok(bytes) if bytes.len() == 32 => {}
                        _ => diags.push(
                            join_key(&r_path, "public_key"),
                            ErrorCode::InvalidValue,
                            "tls.reality.public_key must be 32-byte raw URL-safe base64 (no padding)",
                        ),
                    }
                }
                let sid_ok = short_id.len() <= 16
                    && short_id.len().is_multiple_of(2)
                    && short_id.bytes().all(|b| b.is_ascii_hexdigit());
                if !sid_ok {
                    diags.push(
                        join_key(&r_path, "short_id"),
                        ErrorCode::InvalidValue,
                        "tls.reality.short_id must be even-length ASCII hex of at most 16 characters",
                    );
                }
                let mut rmap = Map::new();
                rmap.insert("public-key".into(), Value::String(pub_key));
                if !short_id.is_empty() {
                    rmap.insert("short-id".into(), Value::String(short_id));
                }
                if pq {
                    rmap.insert("support-x25519mlkem768".into(), Value::Bool(true));
                }
                out.reality = Some(rmap);
            }
        }
    }

    if let Some(mut ech) = cur.opt_object("ech", diags) {
        let e_path = ech.path().to_owned();
        let e_en = ech.opt_bool("enabled", diags).unwrap_or(false);
        let config = ech.opt_listable_str("config", diags);
        let qsn = ech.opt_str("query_server_name", diags);
        ech.reject_if_true(
            "pq_signature_schemes_enabled",
            ErrorCode::UnsupportedValue,
            "tls.ech.pq_signature_schemes_enabled is not supported in Concord",
            diags,
        );
        ech.reject_if_true(
            "dynamic_record_sizing_disabled",
            ErrorCode::UnsupportedValue,
            "tls.ech.dynamic_record_sizing_disabled is not supported in Concord",
            diags,
        );
        ech.reject_unsupported(
            "config_path",
            "tls.ech.config_path is not supported in Concord",
            diags,
        );
        ech.finish(diags);

        if e_en {
            if !enabled {
                diags.push(
                    e_path,
                    ErrorCode::Conflict,
                    "tls.ech.enabled: true cannot be set when tls.enabled is false",
                );
            } else if ctx.is_plain_tls_only()
                || matches!(ctx, TlsContext::ShadowTls | TlsContext::Masque)
            {
                diags.push(
                    e_path,
                    ErrorCode::EngineUnsupported,
                    "tls.ech is not supported on this outbound in Concord",
                );
            } else {
                let mut emap = Map::new();
                emap.insert("enable".into(), Value::Bool(true));
                if let Some(cfgs) = config {
                    let joined = cfgs.join("");
                    if !joined.is_empty() {
                        if STANDARD.decode(joined.as_bytes()).is_err() {
                            diags.push(
                                join_key(&e_path, "config"),
                                ErrorCode::InvalidValue,
                                "tls.ech.config must be valid standard base64",
                            );
                        }
                        emap.insert("config".into(), Value::String(joined));
                    }
                }
                if let Some(name) = qsn
                    && !name.is_empty()
                {
                    emap.insert("query-server-name".into(), Value::String(name));
                }
                out.ech = Some(emap);
            }
        }
    }

    cur.finish(diags);
    out
}

pub fn apply_tls_to_map(tls: &ParsedTls, ctx: TlsContext, dst: &mut Map<String, Value>) {
    if matches!(
        ctx,
        TlsContext::VlessVmess | TlsContext::Http | TlsContext::XhttpDownload
    ) {
        dst.insert("tls".into(), Value::Bool(tls.enabled));
    }
    if !tls.enabled {
        return;
    }
    if let Some(sni) = &tls.server_name
        && !sni.is_empty()
    {
        dst.insert(ctx.sni_key().into(), Value::String(sni.clone()));
    }
    if tls.insecure {
        dst.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    if let Some(alpn) = &tls.alpn {
        dst.insert(
            "alpn".into(),
            Value::Array(alpn.iter().cloned().map(Value::String).collect()),
        );
    }
    if let Some(cert) = &tls.certificate {
        dst.insert("certificate".into(), Value::String(cert.clone()));
    }
    if let Some(fp) = &tls.client_fingerprint {
        dst.insert("client-fingerprint".into(), Value::String(fp.clone()));
    }
    if let Some(reality) = &tls.reality {
        dst.insert("reality-opts".into(), Value::Object(reality.clone()));
    }
    if let Some(ech) = &tls.ech {
        dst.insert("ech-opts".into(), Value::Object(ech.clone()));
    }
    if ctx == TlsContext::Tuic && tls.disable_sni {
        dst.insert("disable-sni".into(), Value::Bool(true));
    }
}

// ============================================================================
// Server-side TLS, Transport & Multiplex (v0.2)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTlsKind {
    /// vmess, vless, trojan: TLS optional, supports REALITY and ECH
    TcpWithReality,
    /// anytls: TLS required (unless shadowtls-wrapped), supports ECH, no REALITY
    AnyTls,
    /// hysteria2, tuic: TLS required, auto-self-signed if omitted, supports ALPN, no ECH/REALITY
    Quic,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedServerTls {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub ech_key: Option<String>,
    pub reality: Option<Map<String, Value>>,
    pub notices: Vec<String>,
}

pub fn parse_server_tls(
    mut cur: ObjectCursor<'_>,
    kind: ServerTlsKind,
    transport_kind: Option<&str>,
    outbounds: &OutboundRegistry,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> ParsedServerTls {
    let mut out = ParsedServerTls::default();
    let tls_path = cur.path().to_owned();

    let enabled = cur.opt_bool("enabled", diags).unwrap_or(false);
    out.enabled = enabled;

    // Explicitly rejected server TLS fields
    for (field, reason) in [
        ("acme", "server tls.acme is not supported in Concord"),
        (
            "min_version",
            "server tls.min_version is not supported in Concord",
        ),
        (
            "max_version",
            "server tls.max_version is not supported in Concord",
        ),
        (
            "cipher_suites",
            "server tls.cipher_suites is not supported in Concord",
        ),
        (
            "curve_preferences",
            "server tls.curve_preferences is not supported in Concord",
        ),
        (
            "certificate_public_key_sha256",
            "server tls.certificate_public_key_sha256 is not supported in Concord",
        ),
    ] {
        cur.reject_unsupported(field, reason, diags);
    }

    let server_name = cur.opt_str("server_name", diags);
    if !enabled && server_name.as_deref().is_some_and(|s| !s.is_empty()) {
        diags.push(
            cur.child_path("server_name"),
            ErrorCode::Conflict,
            "tls.server_name cannot be set when tls.enabled is false",
        );
    } else {
        out.server_name = server_name;
    }

    let cert_inline = cur.opt_listable_str("certificate", diags);
    let cert_path = cur.opt_str("certificate_path", diags);
    let key_inline = cur.opt_listable_str("key", diags);
    let key_path = cur.opt_str("key_path", diags);

    let has_cert_inline = cert_inline
        .as_ref()
        .is_some_and(|l| !l.join("\n").trim().is_empty());
    let has_cert_path = cert_path.as_deref().is_some_and(|p| !p.is_empty());
    let has_key_inline = key_inline
        .as_ref()
        .is_some_and(|l| !l.join("\n").trim().is_empty());
    let has_key_path = key_path.as_deref().is_some_and(|p| !p.is_empty());

    if has_cert_inline && has_cert_path {
        diags.push(
            cur.child_path("certificate_path"),
            ErrorCode::Conflict,
            "tls.certificate and tls.certificate_path cannot both be set",
        );
    }
    if has_key_inline && has_key_path {
        diags.push(
            cur.child_path("key_path"),
            ErrorCode::Conflict,
            "tls.key and tls.key_path cannot both be set",
        );
    }

    if !enabled {
        if has_cert_inline || has_cert_path {
            let f = if has_cert_inline {
                "certificate"
            } else {
                "certificate_path"
            };
            diags.push(
                cur.child_path(f),
                ErrorCode::Conflict,
                format!("tls.{f} cannot be set when tls.enabled is false"),
            );
        }
        if has_key_inline || has_key_path {
            let f = if has_key_inline { "key" } else { "key_path" };
            diags.push(
                cur.child_path(f),
                ErrorCode::Conflict,
                format!("tls.{f} cannot be set when tls.enabled is false"),
            );
        }
    } else {
        if has_cert_inline {
            out.certificate = cert_inline.map(|l| l.join("\n"));
        } else if let Some(p) = cert_path.as_deref().filter(|s| !s.is_empty()) {
            out.certificate =
                read_pem_file(p, base_dir, &cur.child_path("certificate_path"), diags);
        }
        if has_key_inline {
            out.private_key = key_inline.map(|l| l.join("\n"));
        } else if let Some(p) = key_path.as_deref().filter(|s| !s.is_empty()) {
            out.private_key = read_pem_file(p, base_dir, &cur.child_path("key_path"), diags);
        }
    }

    if let Some(alpn) = cur.opt_listable_str("alpn", diags)
        && !alpn.is_empty()
    {
        if !enabled {
            diags.push(
                cur.child_path("alpn"),
                ErrorCode::Conflict,
                "tls.alpn cannot be set when tls.enabled is false",
            );
        } else if kind == ServerTlsKind::Quic {
            out.alpn = Some(alpn);
        } else {
            // TCP listener: validate carrier compatibility
            let bad = alpn.iter().find(|a| {
                let low = a.to_ascii_lowercase();
                if low == "h3" || low.starts_with("h3-") {
                    return true;
                }
                match transport_kind {
                    Some("ws") => !matches!(low.as_str(), "http/1.1" | "h2"),
                    Some("grpc") => !matches!(low.as_str(), "h2"),
                    Some("xhttp") => !matches!(low.as_str(), "h2" | "http/1.1"),
                    _ => !matches!(low.as_str(), "h2" | "http/1.1"),
                }
            });
            if let Some(b) = bad {
                diags.push(
                    cur.child_path("alpn"),
                    ErrorCode::UnsupportedValue,
                    format!("incompatible ALPN \"{b}\" for TCP server inbound"),
                );
            } else {
                out.notices.push(format!(
                    "{tls_path}.alpn: Concord TCP server negotiates carrier ALPN automatically"
                ));
            }
        }
    }

    // ECH
    if let Some(mut ech) = cur.opt_object("ech", diags) {
        let e_path = ech.path().to_owned();
        let e_en = ech.opt_bool("enabled", diags).unwrap_or(false);
        let key_inline = ech.opt_listable_str("key", diags);
        let key_path = ech.opt_str("key_path", diags);
        ech.reject_if_true(
            "pq_signature_schemes_enabled",
            ErrorCode::UnsupportedValue,
            "server tls.ech.pq_signature_schemes_enabled is not supported in Concord",
            diags,
        );
        ech.reject_if_true(
            "dynamic_record_sizing_disabled",
            ErrorCode::UnsupportedValue,
            "server tls.ech.dynamic_record_sizing_disabled is not supported in Concord",
            diags,
        );
        ech.finish(diags);

        if e_en {
            if !enabled {
                diags.push(
                    &e_path,
                    ErrorCode::Conflict,
                    "tls.ech.enabled: true cannot be set when tls.enabled is false",
                );
            } else if kind == ServerTlsKind::Quic {
                diags.push(
                    &e_path,
                    ErrorCode::EngineUnsupported,
                    "server tls.ech is not supported on QUIC listeners (hysteria2/tuic) in Concord",
                );
            } else {
                let has_ki = key_inline
                    .as_ref()
                    .is_some_and(|l| !l.join("\n").trim().is_empty());
                let has_kp = key_path.as_deref().is_some_and(|p| !p.is_empty());
                if has_ki && has_kp {
                    diags.push(
                        join_key(&e_path, "key_path"),
                        ErrorCode::Conflict,
                        "tls.ech.key and tls.ech.key_path cannot both be set",
                    );
                } else if has_ki {
                    out.ech_key = key_inline.map(|l| l.join("\n"));
                } else if let Some(p) = key_path.as_deref().filter(|s| !s.is_empty()) {
                    out.ech_key = read_pem_file(p, base_dir, &join_key(&e_path, "key_path"), diags);
                } else {
                    diags.push(
                        &e_path,
                        ErrorCode::MissingRequiredField,
                        "tls.ech.enabled requires tls.ech.key or tls.ech.key_path",
                    );
                }
            }
        }
    }

    // REALITY
    let mut reality_enabled = false;
    if let Some(mut reality) = cur.opt_object("reality", diags) {
        let r_path = reality.path().to_owned();
        let r_en = reality.opt_bool("enabled", diags).unwrap_or(false);
        let handshake = reality.opt_object("handshake", diags).map(|mut hc| {
            let h_server = hc.req_str("server", diags);
            let h_port = hc.req_port("server_port", diags);
            let h_detour = hc.opt_str("detour", diags).filter(|s| !s.is_empty());
            // Allow dialer no-op defaults if omitted/false, reject unsupported dialer overrides
            hc.reject_if_true(
                "tcp_fast_open",
                ErrorCode::UnsupportedField,
                "reality.handshake.tcp_fast_open is not supported in Concord",
                diags,
            );
            hc.finish(diags);
            (h_server, h_port, h_detour)
        });
        let priv_key = reality.opt_str("private_key", diags).unwrap_or_default();
        let short_ids = reality
            .opt_listable_str("short_id", diags)
            .unwrap_or_default();
        let max_time_diff = reality.opt_str("max_time_difference", diags);
        reality.finish(diags);

        if r_en {
            reality_enabled = true;
            if !enabled {
                diags.push(
                    &r_path,
                    ErrorCode::Conflict,
                    "tls.reality.enabled requires tls.enabled: true",
                );
            } else if kind != ServerTlsKind::TcpWithReality {
                diags.push(
                    &r_path,
                    ErrorCode::EngineUnsupported,
                    "server tls.reality is only supported on vmess, vless, and trojan inbounds in Concord",
                );
            } else {
                if has_cert_inline || has_cert_path || has_key_inline || has_key_path {
                    diags.push(
                        &r_path,
                        ErrorCode::Conflict,
                        "tls.reality cannot be combined with certificate/key",
                    );
                }
                if priv_key.is_empty() {
                    diags.push(
                        join_key(&r_path, "private_key"),
                        ErrorCode::MissingRequiredField,
                        "tls.reality.private_key is required when reality.enabled is true",
                    );
                } else {
                    match URL_SAFE_NO_PAD.decode(priv_key.as_bytes()) {
                        Ok(b) if b.len() == 32 => {}
                        _ => diags.push(
                            join_key(&r_path, "private_key"),
                            ErrorCode::InvalidValue,
                            "tls.reality.private_key must be 32-byte raw URL-safe base64",
                        ),
                    }
                }
                for (si, sid) in short_ids.iter().enumerate() {
                    let ok = sid.len() <= 16
                        && sid.len().is_multiple_of(2)
                        && sid.bytes().all(|b| b.is_ascii_hexdigit());
                    if !ok {
                        diags.push(
                            join_key(&r_path, "short_id"),
                            ErrorCode::InvalidValue,
                            format!(
                                "tls.reality.short_id[{si}] must be even-length ASCII hex of at most 16 characters"
                            ),
                        );
                    }
                }
                let mut rmap = Map::new();
                if let Some((hs, hp, hd)) = handshake {
                    if let (Some(s), Some(p)) = (hs, hp) {
                        let dest = if s.contains(':') && !s.starts_with('[') {
                            format!("[{s}]:{p}")
                        } else {
                            format!("{s}:{p}")
                        };
                        rmap.insert("dest".into(), Value::String(dest));
                    }
                    if let Some(d) = hd {
                        if let Some(cname) = outbounds.resolve_target(&d) {
                            rmap.insert("proxy".into(), Value::String(cname.to_owned()));
                        } else {
                            diags.push(
                                join_key(&join_key(&r_path, "handshake"), "detour"),
                                ErrorCode::InvalidValue,
                                format!(
                                    "reality.handshake.detour references unknown outbound \"{d}\""
                                ),
                            );
                        }
                    }
                } else {
                    diags.push(
                        join_key(&r_path, "handshake"),
                        ErrorCode::MissingRequiredField,
                        "tls.reality.handshake is required when reality.enabled is true",
                    );
                }
                rmap.insert("private-key".into(), Value::String(priv_key));
                if !short_ids.is_empty() {
                    rmap.insert(
                        "short-id".into(),
                        Value::Array(short_ids.into_iter().map(Value::String).collect()),
                    );
                }
                if let Some(sn) = out.server_name.as_deref().filter(|s| !s.is_empty()) {
                    rmap.insert(
                        "server-names".into(),
                        Value::Array(vec![Value::String(sn.to_owned())]),
                    );
                } else {
                    diags.push(
                        join_key(&tls_path, "server_name"),
                        ErrorCode::MissingRequiredField,
                        "tls.server_name is required when tls.reality.enabled is true",
                    );
                }
                if let Some(mtd) = max_time_diff.as_deref().filter(|s| !s.is_empty()) {
                    match parse_duration_us(mtd) {
                        Ok(us) => {
                            rmap.insert("max-time-difference".into(), Value::from(us));
                        }
                        Err(msg) => {
                            diags.push(
                                join_key(&r_path, "max_time_difference"),
                                ErrorCode::InvalidValue,
                                msg,
                            );
                        }
                    }
                }
                out.reality = Some(rmap);
            }
        }
    }

    cur.finish(diags);

    // Certificate presence invariant
    if enabled && !reality_enabled {
        let has_cert = has_cert_inline || has_cert_path;
        let has_key = has_key_inline || has_key_path;
        if has_cert != has_key {
            diags.push(
                &tls_path,
                ErrorCode::Conflict,
                "server tls requires both certificate and key together",
            );
        } else if !has_cert && kind != ServerTlsKind::Quic {
            diags.push(
                &tls_path,
                ErrorCode::MissingRequiredField,
                "server tls.enabled: true requires certificate/certificate_path and key/key_path",
            );
        }
    }

    out
}

pub fn apply_server_tls_to_listener(tls: &ParsedServerTls, dst: &mut Map<String, Value>) {
    if !tls.enabled {
        return;
    }
    if let Some(reality) = &tls.reality {
        dst.insert("reality-config".into(), Value::Object(reality.clone()));
        return;
    }
    if let Some(cert) = &tls.certificate {
        dst.insert("certificate".into(), Value::String(cert.clone()));
    }
    if let Some(key) = &tls.private_key {
        dst.insert("private-key".into(), Value::String(key.clone()));
    }
    if let Some(ech_key) = &tls.ech_key {
        dst.insert("ech-key".into(), Value::String(ech_key.clone()));
    }
    if let Some(alpn) = &tls.alpn {
        dst.insert(
            "alpn".into(),
            Value::Array(alpn.iter().cloned().map(Value::String).collect()),
        );
    }
}

#[derive(Clone, Debug)]
pub struct ParsedServerTransport {
    pub kind: String,
    pub ws_path: Option<String>,
    pub grpc_service_name: Option<String>,
    pub xhttp_config: Option<Map<String, Value>>,
    pub notices: Vec<String>,
}

pub fn parse_server_transport(
    mut cur: ObjectCursor<'_>,
    inbound_type: &str,
    diags: &mut Diagnostics,
) -> Option<ParsedServerTransport> {
    let t_path = cur.path().to_owned();
    let Some(kind) = cur.req_str("type", diags) else {
        cur.finish(diags);
        return None;
    };

    match kind.as_str() {
        "ws" => {
            let path = cur
                .opt_str("path", diags)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_owned());
            let _max_early_data = cur.opt_u32("max_early_data", diags);
            if let Some(hdr_name) = cur.opt_str("early_data_header_name", diags)
                && !hdr_name.is_empty()
                && !hdr_name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
            {
                diags.push(
                    join_key(&t_path, "early_data_header_name"),
                    ErrorCode::EngineUnsupported,
                    format!(
                        "server ws early_data_header_name \"{hdr_name}\" is not supported; Concord only decodes Sec-WebSocket-Protocol"
                    ),
                );
            }
            if let Some(hdrs) = cur.opt_string_map("headers", diags)
                && !hdrs.is_empty()
            {
                diags.push(
                    join_key(&t_path, "headers"),
                    ErrorCode::EngineUnsupported,
                    "custom inbound ws transport.headers matching is not enforced by Concord server",
                );
            }
            cur.finish(diags);
            Some(ParsedServerTransport {
                kind,
                ws_path: Some(path),
                grpc_service_name: None,
                xhttp_config: None,
                notices: Vec::new(),
            })
        }
        "grpc" => {
            let service_name = cur.req_str("service_name", diags);
            cur.reject_unsupported(
                "idle_timeout",
                "server grpc transport.idle_timeout is not supported in Concord",
                diags,
            );
            cur.reject_unsupported(
                "ping_timeout",
                "server grpc transport.ping_timeout is not supported in Concord",
                diags,
            );
            cur.reject_if_true(
                "permit_without_stream",
                ErrorCode::UnsupportedField,
                "server grpc transport.permit_without_stream is not supported in Concord",
                diags,
            );
            cur.finish(diags);
            Some(ParsedServerTransport {
                kind,
                ws_path: None,
                grpc_service_name: service_name,
                xhttp_config: None,
                notices: Vec::new(),
            })
        }
        "xhttp" => {
            if inbound_type != "vless" {
                // Consume known fields so we report clean engine_unsupported on type
                let _ = cur.take_raw("path");
                let _ = cur.take_raw("host");
                let _ = cur.take_raw("mode");
                let _ = cur.take_raw("x_padding_bytes");
                let _ = cur.take_raw("sc_max_each_post_bytes");
                let _ = cur.take_raw("sc_min_posts_interval_ms");
                let _ = cur.take_raw("extra");
                cur.finish(diags);
                diags.push(
                    join_key(&t_path, "type"),
                    ErrorCode::EngineUnsupported,
                    format!(
                        "server xhttp transport is only supported on vless inbounds (not {inbound_type})"
                    ),
                );
                return None;
            }
            let (xcfg, notices) = parse_server_xhttp(cur, diags);
            Some(ParsedServerTransport {
                kind,
                ws_path: None,
                grpc_service_name: None,
                xhttp_config: Some(xcfg),
                notices,
            })
        }
        "http" | "httpupgrade" => {
            let _ = cur.take_raw("host");
            let _ = cur.take_raw("path");
            let _ = cur.take_raw("method");
            let _ = cur.take_raw("headers");
            cur.finish(diags);
            diags.push(
                join_key(&t_path, "type"),
                ErrorCode::EngineUnsupported,
                format!(
                    "server transport type \"{kind}\" is not supported by Concord (supported: ws, grpc, and vless xhttp)"
                ),
            );
            None
        }
        other => {
            cur.finish(diags);
            diags.push(
                join_key(&t_path, "type"),
                ErrorCode::UnsupportedValue,
                format!(
                    "unsupported server transport type \"{other}\"; supported: ws, grpc, xhttp (vless)"
                ),
            );
            None
        }
    }
}

const XHTTP_MAX_PADDING_BYTES: u64 = 1_048_576;
const XHTTP_MAX_I32: u64 = i32::MAX as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct XhttpRange {
    min: u64,
    max: u64,
}

impl XhttpRange {
    fn canonical(self) -> String {
        if self.min == self.max {
            self.min.to_string()
        } else {
            format!("{}-{}", self.min, self.max)
        }
    }
}

#[derive(Clone, Copy)]
struct XhttpRangeBounds {
    min_lower: u64,
    max_lower: u64,
    max_upper: u64,
}

const CLIENT_X_PADDING_BOUNDS: XhttpRangeBounds = XhttpRangeBounds {
    min_lower: 0,
    max_lower: 0,
    max_upper: XHTTP_MAX_PADDING_BYTES,
};

const SERVER_X_PADDING_BOUNDS: XhttpRangeBounds = XhttpRangeBounds {
    min_lower: 0,
    max_lower: 1,
    max_upper: XHTTP_MAX_PADDING_BYTES,
};

const SC_MAX_EACH_POST_BYTES_BOUNDS: XhttpRangeBounds = XhttpRangeBounds {
    min_lower: 1,
    max_lower: 1,
    max_upper: XHTTP_MAX_I32,
};

const SC_MIN_POSTS_INTERVAL_MS_BOUNDS: XhttpRangeBounds = XhttpRangeBounds {
    min_lower: 0,
    max_lower: 1,
    max_upper: XHTTP_MAX_I32,
};

fn parse_ascii_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

/// Parses and strictly validates an XHTTP integer or inclusive `"min-max"` range field.
/// Returns `None` when the key is absent, `null`, empty/whitespace string, or invalid (in which
/// case an `InvalidValue` diagnostic is recorded at the exact field JSONPath).
fn parse_xhttp_range(
    cur: &mut ObjectCursor<'_>,
    key: &str,
    bounds: XhttpRangeBounds,
    diags: &mut Diagnostics,
) -> Option<XhttpRange> {
    let val = cur.take_raw(key)?;
    let path = cur.child_path(key);
    let parsed = match val {
        Value::Null => return None,
        Value::Number(n) => {
            let Some(v) = n.as_u64() else {
                diags.push(
                    path,
                    ErrorCode::InvalidValue,
                    "expected a non-negative integer or \"min-max\" range string",
                );
                return None;
            };
            XhttpRange { min: v, max: v }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some((lo_raw, hi_raw)) = trimmed.split_once('-') {
                let lo_s = lo_raw.trim_ascii();
                let hi_s = hi_raw.trim_ascii();
                let (Some(min), Some(max)) = (parse_ascii_u64(lo_s), parse_ascii_u64(hi_s)) else {
                    diags.push(
                        path,
                        ErrorCode::InvalidValue,
                        format!("invalid xhttp range \"{s}\" (expected integer or \"min-max\")"),
                    );
                    return None;
                };
                if min > max {
                    diags.push(
                        path,
                        ErrorCode::InvalidValue,
                        format!(
                            "invalid xhttp range \"{s}\": min ({min}) must not exceed max ({max})"
                        ),
                    );
                    return None;
                }
                XhttpRange { min, max }
            } else {
                let Some(v) = parse_ascii_u64(trimmed) else {
                    diags.push(
                        path,
                        ErrorCode::InvalidValue,
                        format!("invalid xhttp range \"{s}\" (expected integer or \"min-max\")"),
                    );
                    return None;
                };
                XhttpRange { min: v, max: v }
            }
        }
        _ => {
            diags.push(
                path,
                ErrorCode::InvalidValue,
                "expected a non-negative integer or \"min-max\" range string",
            );
            return None;
        }
    };

    if parsed.min < bounds.min_lower {
        diags.push(
            path,
            ErrorCode::InvalidValue,
            format!(
                "xhttp range \"{}\" min ({}) must be >= {}",
                parsed.canonical(),
                parsed.min,
                bounds.min_lower
            ),
        );
        return None;
    }
    if parsed.max < bounds.max_lower {
        diags.push(
            path,
            ErrorCode::InvalidValue,
            format!(
                "xhttp range \"{}\" max ({}) must be >= {}",
                parsed.canonical(),
                parsed.max,
                bounds.max_lower
            ),
        );
        return None;
    }
    if parsed.max > bounds.max_upper {
        diags.push(
            path,
            ErrorCode::InvalidValue,
            format!(
                "xhttp range \"{}\" max ({}) exceeds maximum allowed {}",
                parsed.canonical(),
                parsed.max,
                bounds.max_upper
            ),
        );
        return None;
    }

    Some(parsed)
}

fn merge_xhttp_range(
    top: Option<XhttpRange>,
    extra: Option<XhttpRange>,
    snake_key: &str,
    camel_key: &str,
    extra_field_path: Option<String>,
    diags: &mut Diagnostics,
) -> Option<XhttpRange> {
    match (top, extra) {
        (Some(t), Some(e)) => {
            if t == e {
                Some(t)
            } else {
                diags.push(
                    extra_field_path.unwrap_or_else(|| camel_key.to_owned()),
                    ErrorCode::Conflict,
                    format!(
                        "conflicting {snake_key} (\"{}\") and extra.{camel_key} (\"{}\")",
                        t.canonical(),
                        e.canonical()
                    ),
                );
                None
            }
        }
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    }
}

fn parse_server_xhttp(
    mut cur: ObjectCursor<'_>,
    diags: &mut Diagnostics,
) -> (Map<String, Value>, Vec<String>) {
    let t_path = cur.path().to_owned();
    let mut cfg = Map::new();
    let mut notices = Vec::new();
    let path = cur
        .opt_str("path", diags)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".to_owned());
    cfg.insert("path".into(), Value::String(path));

    if let Some(host) = cur.opt_str("host", diags)
        && !host.is_empty()
    {
        cfg.insert("host".into(), Value::String(host));
    }

    let mode = cur
        .opt_str("mode", diags)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    if !matches!(
        mode.as_str(),
        "auto" | "stream-one" | "stream-up" | "packet-up"
    ) {
        diags.push(
            cur.child_path("mode"),
            ErrorCode::UnsupportedValue,
            format!(
                "unsupported xhttp mode \"{mode}\"; supported: auto, stream-one, stream-up, packet-up"
            ),
        );
    } else {
        cfg.insert("mode".into(), Value::String(mode));
    }

    let top_x_padding =
        parse_xhttp_range(&mut cur, "x_padding_bytes", SERVER_X_PADDING_BOUNDS, diags);
    let top_sc_max_post = parse_xhttp_range(
        &mut cur,
        "sc_max_each_post_bytes",
        SC_MAX_EACH_POST_BYTES_BOUNDS,
        diags,
    );
    let top_sc_min_interval = parse_xhttp_range(
        &mut cur,
        "sc_min_posts_interval_ms",
        SC_MIN_POSTS_INTERVAL_MS_BOUNDS,
        diags,
    );

    let mut extra_x_padding = None;
    let mut extra_sc_max_post = None;
    let mut extra_sc_min_interval = None;
    let mut extra_x_padding_path = None;
    let mut extra_sc_max_post_path = None;
    let mut extra_sc_min_interval_path = None;

    if let Some(mut extra) = cur.opt_object("extra", diags) {
        extra_x_padding_path = Some(extra.child_path("xPaddingBytes"));
        extra_sc_max_post_path = Some(extra.child_path("scMaxEachPostBytes"));
        extra_sc_min_interval_path = Some(extra.child_path("scMinPostsIntervalMs"));

        if let Some(v) = extra.opt_bool("xPaddingObfsMode", diags) {
            cfg.insert("x-padding-obfs-mode".into(), Value::Bool(v));
        }
        if let Some(v) = extra.opt_bool("noSSEHeader", diags) {
            cfg.insert("no-sse-header".into(), Value::Bool(v));
        }
        extra_x_padding =
            parse_xhttp_range(&mut extra, "xPaddingBytes", SERVER_X_PADDING_BOUNDS, diags);
        extra_sc_max_post = parse_xhttp_range(
            &mut extra,
            "scMaxEachPostBytes",
            SC_MAX_EACH_POST_BYTES_BOUNDS,
            diags,
        );
        extra_sc_min_interval = parse_xhttp_range(
            &mut extra,
            "scMinPostsIntervalMs",
            SC_MIN_POSTS_INTERVAL_MS_BOUNDS,
            diags,
        );
        for (sb_key, cc_key) in [
            ("scStreamUpServerSecs", "sc-stream-up-server-secs"),
            ("scMaxBufferedPosts", "sc-max-buffered-posts"),
        ] {
            if let Some(v) = extra.opt_str_or_int(sb_key, diags) {
                cfg.insert(cc_key.into(), Value::String(v));
            }
        }
        for (sb_key, cc_key) in [
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("sessionPlacement", "session-placement"),
            ("sessionKey", "session-key"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
        ] {
            if let Some(v) = extra.opt_str(sb_key, diags) {
                cfg.insert(cc_key.into(), Value::String(v));
            }
        }
        extra.finish(diags);
    }

    if let Some(padding) = merge_xhttp_range(
        top_x_padding,
        extra_x_padding,
        "x_padding_bytes",
        "xPaddingBytes",
        extra_x_padding_path,
        diags,
    ) {
        cfg.insert("x-padding-bytes".into(), Value::String(padding.canonical()));
    }
    if let Some(max_post) = merge_xhttp_range(
        top_sc_max_post,
        extra_sc_max_post,
        "sc_max_each_post_bytes",
        "scMaxEachPostBytes",
        extra_sc_max_post_path,
        diags,
    ) {
        cfg.insert(
            "sc-max-each-post-bytes".into(),
            Value::String(max_post.canonical()),
        );
    }
    if let Some(interval) = merge_xhttp_range(
        top_sc_min_interval,
        extra_sc_min_interval,
        "sc_min_posts_interval_ms",
        "scMinPostsIntervalMs",
        extra_sc_min_interval_path,
        diags,
    ) {
        // Client-only pacing setting in XHTTP; strictly validated above, not emitted to Concord's
        // server `xhttp-config`, and recorded as an informational notice.
        notices.push(format!(
            "{t_path}: sc_min_posts_interval_ms (\"{}\") is a client-only XHTTP pacing setting and has no effect on server inbounds",
            interval.canonical()
        ));
    }

    cur.finish(diags);
    (cfg, notices)
}

pub fn apply_server_transport_to_listener(
    tr: &ParsedServerTransport,
    dst: &mut Map<String, Value>,
) {
    if let Some(ws) = &tr.ws_path {
        dst.insert("ws-path".into(), Value::String(ws.clone()));
    }
    if let Some(grpc) = &tr.grpc_service_name {
        dst.insert("grpc-service-name".into(), Value::String(grpc.clone()));
    }
    if let Some(xcfg) = &tr.xhttp_config {
        dst.insert("xhttp-config".into(), Value::Object(xcfg.clone()));
    }
}

pub fn parse_server_multiplex(
    mut cur: ObjectCursor<'_>,
    diags: &mut Diagnostics,
) -> Option<Map<String, Value>> {
    let enabled = cur.opt_bool("enabled", diags).unwrap_or(false);
    let padding = cur.opt_bool("padding", diags).unwrap_or(false);

    let mut brutal_enabled = false;
    let mut brutal_map = None;
    if let Some(mut brutal) = cur.opt_object("brutal", diags) {
        let b_en = brutal.opt_bool("enabled", diags).unwrap_or(false);
        let up = brutal.opt_u32("up_mbps", diags);
        let down = brutal.opt_u32("down_mbps", diags);
        brutal.finish(diags);

        if b_en {
            brutal_enabled = true;
            let mut bm = Map::new();
            bm.insert("enabled".into(), Value::Bool(true));
            if let Some(u) = up {
                bm.insert("up".into(), Value::String(format!("{u} Mbps")));
            }
            if let Some(d) = down {
                bm.insert("down".into(), Value::String(format!("{d} Mbps")));
            }
            brutal_map = Some(bm);
        }
    }

    if !enabled {
        if padding {
            diags.push(
                cur.child_path("padding"),
                ErrorCode::Conflict,
                "multiplex.padding: true cannot be set when multiplex.enabled is false",
            );
        }
        if brutal_enabled {
            diags.push(
                cur.child_path("brutal"),
                ErrorCode::Conflict,
                "multiplex.brutal.enabled: true cannot be set when multiplex.enabled is false",
            );
        }
        cur.finish(diags);
        return None;
    }

    cur.finish(diags);

    let mut m = Map::new();
    if padding {
        m.insert("padding".into(), Value::Bool(true));
    }
    if let Some(bm) = brutal_map {
        m.insert("brutal".into(), Value::Object(bm));
    }
    Some(m)
}

// ============================================================================
// Outbound Transport & Multiplex
// ============================================================================

#[derive(Clone, Debug)]
pub struct ParsedTransport {
    pub kind: String,
    pub network: String,
    pub opts_key: String,
    pub opts: Map<String, Value>,
}

pub fn parse_transport(
    mut cur: ObjectCursor<'_>,
    tls_enabled: bool,
    is_trojan: bool,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Option<ParsedTransport> {
    let t_path = cur.path().to_owned();
    let Some(kind) = cur.req_str("type", diags) else {
        cur.finish(diags);
        return None;
    };

    match kind.as_str() {
        "ws" => {
            let path = cur.opt_str("path", diags).unwrap_or_default();
            let headers = cur.opt_string_map("headers", diags).unwrap_or_default();
            let max_early_data = cur.opt_u32("max_early_data", diags).unwrap_or(0);
            let early_data_header_name = cur
                .opt_str("early_data_header_name", diags)
                .unwrap_or_default();
            cur.finish(diags);

            let mut opts = Map::new();
            if !path.is_empty() {
                opts.insert("path".into(), Value::String(path));
            }
            if !headers.is_empty() {
                opts.insert("headers".into(), string_map_to_value(&headers));
            }
            if max_early_data > 0 {
                opts.insert("max-early-data".into(), Value::from(max_early_data));
            }
            if !early_data_header_name.is_empty() {
                opts.insert(
                    "early-data-header-name".into(),
                    Value::String(early_data_header_name),
                );
            }
            Some(ParsedTransport {
                kind,
                network: "ws".to_owned(),
                opts_key: "ws-opts".to_owned(),
                opts,
            })
        }
        "httpupgrade" => {
            let host = cur.opt_str("host", diags);
            let path = cur.opt_str("path", diags).unwrap_or_default();
            let mut headers = cur.opt_string_map("headers", diags).unwrap_or_default();
            cur.finish(diags);

            if let Some(h) = host
                && !h.is_empty()
                && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
            {
                headers.insert("Host".to_owned(), h);
            }
            let mut opts = Map::new();
            if !path.is_empty() {
                opts.insert("path".into(), Value::String(path));
            }
            if !headers.is_empty() {
                opts.insert("headers".into(), string_map_to_value(&headers));
            }
            opts.insert("v2ray-http-upgrade".into(), Value::Bool(true));
            Some(ParsedTransport {
                kind,
                network: "httpupgrade".to_owned(),
                opts_key: "ws-opts".to_owned(),
                opts,
            })
        }
        "grpc" => {
            let service_name = cur.opt_str("service_name", diags).unwrap_or_default();
            let idle_timeout = cur.opt_str("idle_timeout", diags);
            let ping_timeout = cur.opt_str("ping_timeout", diags);
            cur.reject_if_true(
                "permit_without_stream",
                ErrorCode::UnsupportedField,
                "transport.permit_without_stream is not supported in Concord",
                diags,
            );
            cur.finish(diags);

            let mut ping_interval_secs = 0u64;
            if let Some(dur) = idle_timeout
                && !dur.is_empty()
            {
                match parse_duration_secs(&dur) {
                    Ok(secs) => ping_interval_secs = secs,
                    Err(msg) => diags.push(
                        join_key(&t_path, "idle_timeout"),
                        ErrorCode::InvalidValue,
                        msg,
                    ),
                }
            }
            if let Some(dur) = ping_timeout
                && !dur.is_empty()
            {
                if let Err(msg) = parse_duration_secs(&dur) {
                    diags.push(
                        join_key(&t_path, "ping_timeout"),
                        ErrorCode::InvalidValue,
                        msg,
                    );
                }
            }

            let mut opts = Map::new();
            if !service_name.is_empty() {
                opts.insert("grpc-service-name".into(), Value::String(service_name));
            }
            if ping_interval_secs > 0 {
                opts.insert("ping-interval".into(), Value::from(ping_interval_secs));
            }
            Some(ParsedTransport {
                kind,
                network: "grpc".to_owned(),
                opts_key: "grpc-opts".to_owned(),
                opts,
            })
        }
        "http" => {
            let host = cur.opt_listable_str("host", diags).unwrap_or_default();
            let path = cur.opt_str("path", diags).unwrap_or_default();
            let method = cur.opt_str("method", diags).unwrap_or_default();
            let headers = cur.opt_string_map("headers", diags).unwrap_or_default();
            cur.reject_unsupported(
                "idle_timeout",
                "http transport idle_timeout is not supported in Concord",
                diags,
            );
            cur.reject_unsupported(
                "ping_timeout",
                "http transport ping_timeout is not supported in Concord",
                diags,
            );
            cur.finish(diags);

            if is_trojan {
                diags.push(
                    join_key(&t_path, "type"),
                    ErrorCode::EngineUnsupported,
                    "Concord trojan outbound only supports tcp, ws, grpc, httpupgrade, and xhttp transports (not http/h2)",
                );
                return None;
            }

            if tls_enabled {
                let mut opts = Map::new();
                if !host.is_empty() {
                    opts.insert(
                        "host".into(),
                        Value::Array(host.into_iter().map(Value::String).collect()),
                    );
                }
                if !path.is_empty() {
                    opts.insert("path".into(), Value::String(path));
                }
                if !method.is_empty() || !headers.is_empty() {
                    if !method.is_empty() {
                        diags.push(
                            join_key(&t_path, "method"),
                            ErrorCode::EngineUnsupported,
                            "custom HTTP method is not supported on TLS h2 transport in Concord",
                        );
                    }
                    if !headers.is_empty() {
                        diags.push(
                            join_key(&t_path, "headers"),
                            ErrorCode::EngineUnsupported,
                            "custom headers are not supported on TLS h2 transport in Concord",
                        );
                    }
                }
                Some(ParsedTransport {
                    kind,
                    network: "h2".to_owned(),
                    opts_key: "h2-opts".to_owned(),
                    opts,
                })
            } else {
                let mut opts = Map::new();
                if !method.is_empty() {
                    opts.insert("method".into(), Value::String(method));
                }
                if !path.is_empty() {
                    opts.insert("path".into(), Value::Array(vec![Value::String(path)]));
                }
                let mut hdr_map = Map::new();
                if !host.is_empty() {
                    hdr_map.insert(
                        "Host".into(),
                        Value::Array(host.into_iter().map(Value::String).collect()),
                    );
                }
                for (k, v) in headers {
                    hdr_map.insert(k, Value::Array(vec![Value::String(v)]));
                }
                if !hdr_map.is_empty() {
                    opts.insert("headers".into(), Value::Object(hdr_map));
                }
                Some(ParsedTransport {
                    kind,
                    network: "http".to_owned(),
                    opts_key: "http-opts".to_owned(),
                    opts,
                })
            }
        }
        "xhttp" => {
            let opts = parse_xhttp(cur, base_dir, diags);
            Some(ParsedTransport {
                kind,
                network: "xhttp".to_owned(),
                opts_key: "xhttp-opts".to_owned(),
                opts,
            })
        }
        other => {
            cur.finish(diags);
            diags.push(
                join_key(&t_path, "type"),
                ErrorCode::UnsupportedValue,
                format!(
                    "unsupported transport type \"{other}\"; supported: ws, httpupgrade, grpc, http, xhttp"
                ),
            );
            None
        }
    }
}

fn parse_xmux(mut cur: ObjectCursor<'_>, diags: &mut Diagnostics) -> Map<String, Value> {
    let mut out = Map::new();
    for (sb_key, cc_key) in [
        ("maxConcurrency", "max-concurrency"),
        ("maxConnections", "max-connections"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
    ] {
        if let Some(v) = cur.opt_str_or_int(sb_key, diags) {
            out.insert(cc_key.into(), Value::String(v));
        }
    }
    if let Some(ka) = cur.opt_u32("hKeepAlivePeriod", diags) {
        out.insert("h-keep-alive-period".into(), Value::from(ka));
    }
    cur.finish(diags);
    out
}

fn parse_xhttp(
    mut cur: ObjectCursor<'_>,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Map<String, Value> {
    let mut opts = Map::new();

    let mode = cur
        .opt_str("mode", diags)
        .unwrap_or_else(|| "auto".to_owned());
    if !matches!(
        mode.as_str(),
        "auto" | "stream-one" | "stream-up" | "packet-up"
    ) {
        diags.push(
            cur.child_path("mode"),
            ErrorCode::UnsupportedValue,
            format!(
                "unsupported xhttp mode \"{mode}\"; supported: auto, stream-one, stream-up, packet-up"
            ),
        );
    } else {
        opts.insert("mode".into(), Value::String(mode));
    }

    let path = cur.opt_str("path", diags).unwrap_or_else(|| "/".to_owned());
    opts.insert("path".into(), Value::String(path));

    if let Some(host) = cur.opt_str("host", diags)
        && !host.is_empty()
    {
        opts.insert("host".into(), Value::String(host));
    }

    let mut headers = cur.opt_string_map("headers", diags).unwrap_or_default();

    let top_x_padding =
        parse_xhttp_range(&mut cur, "x_padding_bytes", CLIENT_X_PADDING_BOUNDS, diags);
    let top_sc_max_post = parse_xhttp_range(
        &mut cur,
        "sc_max_each_post_bytes",
        SC_MAX_EACH_POST_BYTES_BOUNDS,
        diags,
    );
    let top_sc_min_interval = parse_xhttp_range(
        &mut cur,
        "sc_min_posts_interval_ms",
        SC_MIN_POSTS_INTERVAL_MS_BOUNDS,
        diags,
    );

    let mut extra_x_padding = None;
    let mut extra_sc_max_post = None;
    let mut extra_sc_min_interval = None;
    let mut extra_x_padding_path = None;
    let mut extra_sc_max_post_path = None;
    let mut extra_sc_min_interval_path = None;

    if let Some(mut extra) = cur.opt_object("extra", diags) {
        let extra_path = extra.path().to_owned();
        extra_x_padding_path = Some(extra.child_path("xPaddingBytes"));
        extra_sc_max_post_path = Some(extra.child_path("scMaxEachPostBytes"));
        extra_sc_min_interval_path = Some(extra.child_path("scMinPostsIntervalMs"));

        if let Some(extra_hdrs) = extra.opt_string_map("headers", diags) {
            for (k, v) in extra_hdrs {
                if let Some(existing) = headers.get(&k) {
                    if existing != &v {
                        diags.push(
                            join_key(&join_key(&extra_path, "headers"), &k),
                            ErrorCode::Conflict,
                            format!(
                                "header \"{k}\" defined with conflicting values in transport.headers and transport.extra.headers"
                            ),
                        );
                    }
                } else {
                    headers.insert(k, v);
                }
            }
        }

        if let Some(v) = extra.opt_bool("noGRPCHeader", diags) {
            opts.insert("no-grpc-header".into(), Value::Bool(v));
        }
        if let Some(v) = extra.opt_bool("xPaddingObfsMode", diags) {
            opts.insert("x-padding-obfs-mode".into(), Value::Bool(v));
        }

        extra_x_padding =
            parse_xhttp_range(&mut extra, "xPaddingBytes", CLIENT_X_PADDING_BOUNDS, diags);
        extra_sc_max_post = parse_xhttp_range(
            &mut extra,
            "scMaxEachPostBytes",
            SC_MAX_EACH_POST_BYTES_BOUNDS,
            diags,
        );
        extra_sc_min_interval = parse_xhttp_range(
            &mut extra,
            "scMinPostsIntervalMs",
            SC_MIN_POSTS_INTERVAL_MS_BOUNDS,
            diags,
        );

        for (sb_key, cc_key) in [
            ("sessionLength", "session-length"),
            ("uplinkChunkSize", "uplink-chunk-size"),
        ] {
            if let Some(v) = extra.opt_str_or_int(sb_key, diags) {
                opts.insert(cc_key.into(), Value::String(v));
            }
        }

        for (sb_key, cc_key) in [
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("uplinkHTTPMethod", "uplink-http-method"),
            ("sessionPlacement", "session-placement"),
            ("sessionKey", "session-key"),
            ("sessionTable", "session-table"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
        ] {
            if let Some(v) = extra.opt_str(sb_key, diags) {
                opts.insert(cc_key.into(), Value::String(v));
            }
        }

        if let Some(xmux) = extra.opt_object("xmux", diags) {
            let reuse = parse_xmux(xmux, diags);
            if !reuse.is_empty() {
                opts.insert("reuse-settings".into(), Value::Object(reuse));
            }
        }

        if let Some(mut dl) = extra.opt_object("downloadSettings", diags) {
            let dl_map = parse_xhttp_download(&mut dl, base_dir, diags);
            dl.finish(diags);
            opts.insert("download-settings".into(), Value::Object(dl_map));
        }

        extra.finish(diags);
    }

    if let Some(padding) = merge_xhttp_range(
        top_x_padding,
        extra_x_padding,
        "x_padding_bytes",
        "xPaddingBytes",
        extra_x_padding_path,
        diags,
    ) {
        opts.insert("x-padding-bytes".into(), Value::String(padding.canonical()));
    }
    if let Some(max_post) = merge_xhttp_range(
        top_sc_max_post,
        extra_sc_max_post,
        "sc_max_each_post_bytes",
        "scMaxEachPostBytes",
        extra_sc_max_post_path,
        diags,
    ) {
        opts.insert(
            "sc-max-each-post-bytes".into(),
            Value::String(max_post.canonical()),
        );
    }
    if let Some(interval) = merge_xhttp_range(
        top_sc_min_interval,
        extra_sc_min_interval,
        "sc_min_posts_interval_ms",
        "scMinPostsIntervalMs",
        extra_sc_min_interval_path,
        diags,
    ) {
        opts.insert(
            "sc-min-posts-interval-ms".into(),
            Value::String(interval.canonical()),
        );
    }

    if !headers.is_empty() {
        opts.insert("headers".into(), string_map_to_value(&headers));
    }

    cur.finish(diags);
    opts
}

fn parse_xhttp_download(
    dl: &mut ObjectCursor<'_>,
    base_dir: &Path,
    diags: &mut Diagnostics,
) -> Map<String, Value> {
    let mut out = Map::new();

    let server = dl.opt_str("server", diags);
    let address = dl.opt_str("address", diags);
    match (server, address) {
        (Some(_), Some(_)) => {
            diags.push(
                dl.child_path("address"),
                ErrorCode::Conflict,
                "downloadSettings cannot specify both \"server\" and \"address\"",
            );
        }
        (Some(s), None) | (None, Some(s)) => {
            if !s.is_empty() {
                out.insert("server".into(), Value::String(s));
            }
        }
        (None, None) => {}
    }

    let server_port = dl.opt_u16("server_port", diags);
    let port = dl.opt_u16("port", diags);
    match (server_port, port) {
        (Some(_), Some(_)) => {
            diags.push(
                dl.child_path("port"),
                ErrorCode::Conflict,
                "downloadSettings cannot specify both \"server_port\" and \"port\"",
            );
        }
        (Some(p), None) | (None, Some(p)) => {
            if p == 0 {
                diags.push(
                    dl.child_path("server_port"),
                    ErrorCode::InvalidValue,
                    "port must be in 1..=65535",
                );
            } else {
                out.insert("port".into(), Value::from(p));
            }
        }
        (None, None) => {}
    }

    if let Some(path) = dl.opt_str("path", diags) {
        out.insert("path".into(), Value::String(path));
    }
    if let Some(host) = dl.opt_str("host", diags) {
        out.insert("host".into(), Value::String(host));
    }
    if let Some(headers) = dl.opt_string_map("headers", diags) {
        out.insert("headers".into(), string_map_to_value(&headers));
    }
    if let Some(tls_cur) = dl.opt_object("tls", diags) {
        let parsed = parse_tls(tls_cur, TlsContext::XhttpDownload, base_dir, diags);
        apply_tls_to_map(&parsed, TlsContext::XhttpDownload, &mut out);
    }
    if let Some(xmux) = dl.opt_object("xmux", diags) {
        let reuse = parse_xmux(xmux, diags);
        if !reuse.is_empty() {
            out.insert("reuse-settings".into(), Value::Object(reuse));
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct ParsedMultiplex {
    pub enabled: bool,
    pub map: Map<String, Value>,
}

pub fn parse_multiplex(mut cur: ObjectCursor<'_>, diags: &mut Diagnostics) -> ParsedMultiplex {
    let enabled = cur.opt_bool("enabled", diags).unwrap_or(false);
    let protocol = cur
        .opt_str("protocol", diags)
        .unwrap_or_else(|| "h2mux".to_owned());
    let max_connections = cur.opt_u32("max_connections", diags);
    let min_streams = cur.opt_u32("min_streams", diags);
    let max_streams = cur.opt_u32("max_streams", diags);
    let padding = cur.opt_bool("padding", diags).unwrap_or(false);

    let mut brutal_enabled = false;
    let mut brutal_map = None;
    if let Some(mut brutal) = cur.opt_object("brutal", diags) {
        let b_en = brutal.opt_bool("enabled", diags).unwrap_or(false);
        let up = brutal.opt_u32("up_mbps", diags);
        let down = brutal.opt_u32("down_mbps", diags);
        brutal.finish(diags);

        if b_en {
            brutal_enabled = true;
            let mut bm = Map::new();
            bm.insert("enabled".into(), Value::Bool(true));
            if let Some(u) = up {
                bm.insert("up".into(), Value::String(format!("{u} Mbps")));
            }
            if let Some(d) = down {
                bm.insert("down".into(), Value::String(format!("{d} Mbps")));
            }
            brutal_map = Some(bm);
        }
    }

    if !enabled {
        if padding {
            diags.push(
                cur.child_path("padding"),
                ErrorCode::Conflict,
                "multiplex.padding: true cannot be set when multiplex.enabled is false",
            );
        }
        if brutal_enabled {
            diags.push(
                cur.child_path("brutal"),
                ErrorCode::Conflict,
                "multiplex.brutal.enabled: true cannot be set when multiplex.enabled is false",
            );
        }
    } else if !matches!(protocol.as_str(), "smux" | "yamux" | "h2mux") {
        diags.push(
            cur.child_path("protocol"),
            ErrorCode::UnsupportedValue,
            format!("unsupported multiplex protocol \"{protocol}\"; supported: smux, yamux, h2mux"),
        );
    }

    cur.finish(diags);

    let mut map = Map::new();
    map.insert("enabled".into(), Value::Bool(enabled));
    if enabled {
        map.insert("protocol".into(), Value::String(protocol));
        if let Some(v) = max_connections {
            map.insert("max-connections".into(), Value::from(v));
        }
        if let Some(v) = min_streams {
            map.insert("min-streams".into(), Value::from(v));
        }
        if let Some(v) = max_streams {
            map.insert("max-streams".into(), Value::from(v));
        }
        if padding {
            map.insert("padding".into(), Value::Bool(true));
        }
        if let Some(bm) = brutal_map {
            map.insert("brutal-opts".into(), Value::Object(bm));
        }
    }

    ParsedMultiplex { enabled, map }
}

pub fn string_map_to_value(map: &IndexMap<String, String>) -> Value {
    let mut obj = Map::with_capacity(map.len());
    for (k, v) in map {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}
