use std::collections::HashMap;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use concord_api::Control;
use concord_proto::types::LogLevel;
use http::header::{AUTHORIZATION, HOST, LOCATION, PROXY_AUTHORIZATION, USER_AGENT};
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rand::Rng;
use rustls::pki_types::ServerName;
use serde_json::{Map, Value};
use singbox_config::srs::{MAX_SRS_COMPRESSED_BYTES, parse_srs, srs_to_classical_lines};
use singbox_config::{
    RemoteRuleSetFormat, RemoteRuleSetSpec, TranslatedConfig, parse_source_ruleset_to_classical,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::runner::{LogSink, log_write};

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Debug)]
pub struct DetourProxyEndpoint {
    pub port: u16,
    pub username: String,
    pub password: String,
}

/// Ensures `<base_dir>/cache/rule-sets/` exists and writes empty placeholder files for any
/// remote rule-set that does not already have a cached file on disk (so Concord startup never blocks).
pub fn seed_remote_ruleset_placeholders(
    base_dir: &Path,
    specs: &[RemoteRuleSetSpec],
) -> Result<(), String> {
    if specs.is_empty() {
        return Ok(());
    }
    for spec in specs {
        let full = base_dir.join(&spec.cache_rel_path);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create rule-set cache directory {}: {err}",
                    parent.display()
                )
            })?;
        }
        if !full.exists() {
            std::fs::write(&full, b"").map_err(|err| {
                format!(
                    "failed to create rule-set cache placeholder {}: {err}",
                    full.display()
                )
            })?;
        }
    }
    Ok(())
}

/// If any remote rule-set requests a non-direct `download_detour`, injects internal loopback
/// authenticated HTTP proxy listeners pinned to those exact Concord outbound names and returns
/// `(updated_yaml, detour_concord_name -> DetourProxyEndpoint)`.
pub fn prepare_runtime_yaml_with_detours(
    translated: &TranslatedConfig,
) -> Result<(String, HashMap<String, DetourProxyEndpoint>), String> {
    let mut needed: Vec<String> = Vec::new();
    for spec in &translated.remote_rule_sets {
        if !spec.download_detour_is_direct
            && let Some(cname) = &spec.download_detour_concord
            && !needed.contains(cname)
        {
            needed.push(cname.clone());
        }
    }
    if needed.is_empty() {
        return Ok((translated.yaml.clone(), HashMap::new()));
    }

    let mut raw = translated.raw.clone();
    let mut listeners: Vec<Value> = match raw.general.get("listeners") {
        Some(Value::Array(arr)) => arr.clone(),
        _ => Vec::new(),
    };

    let mut endpoints = HashMap::new();
    let mut rng = rand::rng();

    for (i, cname) in needed.into_iter().enumerate() {
        let port = pick_ephemeral_loopback_port()?;
        let mut user_bytes = [0u8; 12];
        let mut pass_bytes = [0u8; 24];
        rng.fill_bytes(&mut user_bytes);
        rng.fill_bytes(&mut pass_bytes);
        let username = hex::encode(user_bytes);
        let password = hex::encode(pass_bytes);

        let mut user_obj = Map::new();
        user_obj.insert("username".into(), Value::String(username.clone()));
        user_obj.insert("password".into(), Value::String(password.clone()));

        let mut l = Map::new();
        l.insert("name".into(), Value::String(format!("__sb_rs_detour_{i}")));
        l.insert("type".into(), Value::String("http".into()));
        l.insert("listen".into(), Value::String("127.0.0.1".into()));
        l.insert("port".into(), Value::from(port));
        l.insert("proxy".into(), Value::String(cname.clone()));
        l.insert("users".into(), Value::Array(vec![Value::Object(user_obj)]));
        listeners.push(Value::Object(l));

        endpoints.insert(
            cname,
            DetourProxyEndpoint {
                port,
                username,
                password,
            },
        );
    }

    raw.general
        .insert("listeners".into(), Value::Array(listeners));
    let yaml = concord_config::raw_to_yaml(&raw);
    Ok((yaml, endpoints))
}

fn pick_ephemeral_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|err| {
        format!("failed to allocate loopback port for rule_set download_detour: {err}")
    })?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to read loopback port: {err}"))?
        .port();
    drop(listener);
    Ok(port)
}

/// Spawns one background sync task per remote rule-set (fetches immediately on startup, then
/// refreshes every `update_interval_secs` until `stop` is cancelled).
pub fn spawn_remote_ruleset_sync(
    control: Arc<Control>,
    base_dir: PathBuf,
    specs: Vec<RemoteRuleSetSpec>,
    detours: HashMap<String, DetourProxyEndpoint>,
    sink: Arc<Mutex<LogSink>>,
    stop: CancellationToken,
) {
    if specs.is_empty() {
        return;
    }

    for spec in specs {
        let control = Arc::clone(&control);
        let base_dir = base_dir.clone();
        let detour = spec
            .download_detour_concord
            .as_ref()
            .and_then(|c| detours.get(c))
            .cloned();
        let sink = Arc::clone(&sink);
        let stop = stop.clone();

        tokio::spawn(async move {
            // Brief yield on detoured fetches so Concord's internal HTTP listener finishes binding
            if detour.is_some() {
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_millis(150)) => {}
                }
            }

            let interval = Duration::from_secs(spec.update_interval_secs.max(1));
            loop {
                match sync_one(&control, &base_dir, &spec, detour.as_ref()).await {
                    Ok(count) => {
                        log_write(
                            &sink,
                            LogLevel::Info,
                            &format!("remote rule_set \"{}\" updated ({count} rules)", spec.tag),
                        );
                    }
                    Err(err) => {
                        log_write(
                            &sink,
                            LogLevel::Warning,
                            &format!("remote rule_set \"{}\" sync failed: {err}", spec.tag),
                        );
                    }
                }

                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(interval) => {}
                }
            }
        });
    }
}

async fn sync_one(
    control: &Control,
    base_dir: &Path,
    spec: &RemoteRuleSetSpec,
    detour: Option<&DetourProxyEndpoint>,
) -> Result<usize, String> {
    let bytes = tokio::time::timeout(FETCH_TIMEOUT, fetch_url_bytes(&spec.url, detour))
        .await
        .map_err(|_| format!("timeout fetching {}", spec.url))??;

    let lines = match spec.format {
        RemoteRuleSetFormat::Binary => {
            let decoded = parse_srs(&bytes).map_err(|err| format!(".srs decode failed: {err}"))?;
            srs_to_classical_lines(&decoded.rules)
        }
        RemoteRuleSetFormat::Source => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|err| format!("remote source rule_set is not valid UTF-8: {err}"))?;
            parse_source_ruleset_to_classical(text)?
        }
    };

    let mut content = String::new();
    for line in &lines {
        content.push_str(line);
        content.push('\n');
    }

    let dest = base_dir.join(&spec.cache_rel_path);
    atomic_write_file(&dest, content.as_bytes())
        .map_err(|err| format!("failed to write cache {}: {err}", dest.display()))?;

    control
        .rule_provider_update(&spec.tag)
        .await
        .map_err(|err| format!("rule_provider_update failed: {err}"))?;

    Ok(lines.len())
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

async fn fetch_url_bytes(
    initial_url: &str,
    detour: Option<&DetourProxyEndpoint>,
) -> Result<Vec<u8>, String> {
    let mut current_url = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let uri: http::Uri = current_url
            .parse()
            .map_err(|err| format!("invalid URL \"{current_url}\": {err}"))?;
        let scheme = uri.scheme_str().unwrap_or("");
        let is_https = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(format!("unsupported URL scheme \"{other}\"")),
        };
        let host = uri
            .host()
            .ok_or_else(|| format!("URL missing host: \"{current_url}\""))?
            .to_owned();
        let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        let (status, location, body) = if let Some(proxy) = detour {
            if is_https {
                let tunneled = connect_via_http_proxy(proxy, &host, port).await?;
                let tls_stream = wrap_tls(tunneled, &host).await?;
                send_http1_get(tls_stream, &host, port, is_https, &path_and_query, None).await?
            } else {
                let stream = TcpStream::connect(("127.0.0.1", proxy.port))
                    .await
                    .map_err(|err| format!("failed to connect to detour proxy: {err}"))?;
                let auth = basic_auth_header(&proxy.username, &proxy.password);
                send_http1_get(stream, &host, port, false, &current_url, Some(&auth)).await?
            }
        } else {
            let clean_host = host.trim_matches(['[', ']']);
            let stream = TcpStream::connect((clean_host, port))
                .await
                .map_err(|err| format!("TCP connect to {host}:{port} failed: {err}"))?;
            if is_https {
                let tls_stream = wrap_tls(stream, &host).await?;
                send_http1_get(tls_stream, &host, port, true, &path_and_query, None).await?
            } else {
                send_http1_get(stream, &host, port, false, &path_and_query, None).await?
            }
        };

        if status.is_redirection()
            && let Some(loc) = location
        {
            current_url = resolve_redirect(&current_url, &loc)?;
            continue;
        }

        if !status.is_success() {
            return Err(format!("HTTP {status} fetching {current_url}"));
        }
        return Ok(body);
    }

    Err(format!("too many redirects fetching {initial_url}"))
}

fn basic_auth_header(username: &str, password: &str) -> String {
    let creds = STANDARD.encode(format!("{username}:{password}"));
    format!("Basic {creds}")
}

async fn connect_via_http_proxy(
    proxy: &DetourProxyEndpoint,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port))
        .await
        .map_err(|err| format!("detour proxy connect failed: {err}"))?;
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let auth = basic_auth_header(&proxy.username, &proxy.password);
    let req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| format!("detour CONNECT write failed: {err}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|err| format!("detour CONNECT read failed: {err}"))?;
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200\r\n") {
        return Err(format!("detour CONNECT rejected: {}", status_line.trim()));
    }
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|err| format!("detour CONNECT header read failed: {err}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(reader.into_inner())
}

async fn wrap_tls(
    stream: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let system = Arc::new(concord_tls::SystemRoots::default());
    let trust = concord_tls::TrustStore::with_system_roots(Arc::default(), system, &[], Vec::new());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(trust.anchors().iter().cloned());
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let clean_host = host.trim_matches(['[', ']']).to_owned();
    let server_name = ServerName::try_from(clean_host)
        .map_err(|_| format!("invalid TLS server name \"{host}\""))?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|err| format!("TLS handshake failed for {host}: {err}"))
}

async fn send_http1_get<S>(
    io: S,
    host: &str,
    port: u16,
    is_https: bool,
    request_target: &str,
    proxy_auth: Option<&str>,
) -> Result<(http::StatusCode, Option<String>, Vec<u8>), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| format!("HTTP/1.1 handshake failed: {err}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let default_port = if is_https { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };

    let mut builder = Request::builder()
        .method("GET")
        .uri(request_target)
        .header(HOST, host_header)
        .header(USER_AGENT, "sing-box/0.2.2-rust");
    if let Some(auth) = proxy_auth {
        builder = builder.header(PROXY_AUTHORIZATION, auth);
    }
    let req = builder
        .body(Empty::<hyper::body::Bytes>::new())
        .map_err(|err| format!("failed to build HTTP request: {err}"))?;

    let _ = AUTHORIZATION; // keep import clean if needed later
    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = resp.status();
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| format!("HTTP body read error: {err}"))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > MAX_SRS_COMPRESSED_BYTES {
                return Err(format!(
                    "remote rule_set response exceeds maximum allowed size of {} bytes",
                    MAX_SRS_COMPRESSED_BYTES
                ));
            }
            out.extend_from_slice(&data);
        }
    }

    Ok((status, location, out))
}

fn resolve_redirect(base: &str, loc: &str) -> Result<String, String> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_owned());
    }
    let base_uri: http::Uri = base
        .parse()
        .map_err(|err| format!("invalid base URL \"{base}\": {err}"))?;
    let scheme = base_uri.scheme_str().unwrap_or("https");
    let authority = base_uri
        .authority()
        .ok_or_else(|| format!("base URL missing authority: \"{base}\""))?
        .as_str();
    if loc.starts_with('/') {
        Ok(format!("{scheme}://{authority}{loc}"))
    } else {
        Ok(format!("{scheme}://{authority}/{loc}"))
    }
}
