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
//! Live dual-instance client against the official Psiphon server list.
//!
//! Downloads and verifies the official server list, then concurrently connects
//! two independent `Instance`s (one per egress region, default `US` and `DE`)
//! using OSSH entries from that region. Each instance opens a `direct-tcpip`
//! channel to `ip-api.com:80` and prints the observed exit country/IP.
//!
//! Usage: `cargo run --example live_dual -- [regionA] [regionB]
//!         [--protocol OSSH|TLS-OSSH|UNFRONTED-MEEK-OSSH|UNFRONTED-MEEK-HTTPS-OSSH]
//!         [--list-file <path>] [--sni <name|none>] [--host ip|sni]`
//!
//! `--list-file` reads a locally saved `server_list_compressed` package (still
//! signature-verified) instead of downloading it.
//! `--sni none` (default) uses the server IP as TLS ServerName and sends no
//! SNI; `--sni <name>` sends that SNI. `--host ip|sni` selects the HTTP Host
//! header value for unfronted meek; when omitted, the dialer default is used
//! (`sni` for HTTPS, `ip` for HTTP).
//!
//! Secrets and entry IPs are never printed; only counts, region labels,
//! diagnostic IDs, and exit results.

use psiphon_rust::config::{OutboundConfig, Protocol};
use psiphon_rust::instance::{
    BoxStream, Instance, ReconnectPolicy, TcpDialFuture, TcpDialer,
};
use psiphon_rust::server_entry::ServerEntry;
use psiphon_rust::server_list::{
    download_server_list, filter_entries, region_counts, verify_and_parse,
    DEFAULT_SIGNATURE_PUBLIC_KEY, DEFAULT_SERVER_LIST_URL,
};
use psiphon_rust::meek::{MeekDialer, MeekHostHeaderMode};
use psiphon_rust::tls_ossh::TlsOsshDialer;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROPAGATION_CHANNEL_ID: &str = "24BCA4EE20BEB92C";
const SPONSOR_ID: &str = "721AE60D76700F5A";
const MAX_ATTEMPTS: usize = 8;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

struct RealTcpDialer;

impl TcpDialer for RealTcpDialer {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> TcpDialFuture<'a> {
        Box::pin(async move {
            let stream = tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(dst))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

struct ExitInfo {
    country_code: String,
    country: String,
    query: String,
}

#[derive(Clone, Default)]
struct LiveDialOptions {
    sni: Option<String>,
    host_mode: Option<MeekHostHeaderMode>,
}

struct LiveResult {
    region: String,
    country_code: String,
    country: String,
    query: String,
}

async fn attempt_entry(
    region: &str,
    entry: &ServerEntry,
    index: usize,
    protocol: Protocol,
    options: &LiveDialOptions,
) -> Result<ExitInfo, String> {
    let config_json = serde_json::json!({
        "type": "psiphon",
        "tag": format!("live-dual-{region}-{index}"),
        "egress_region": region,
        "protocols": [protocol.as_str()],
        "propagation_channel_id": PROPAGATION_CHANNEL_ID,
        "sponsor_id": SPONSOR_ID,
    })
    .to_string();
    let config = OutboundConfig::from_json_str(&config_json).map_err(|e| e.to_string())?;

    let work = async {
        let inst = Instance::with_policy_and_timeout(
            &config,
            entry.clone(),
            ReconnectPolicy::default(),
            DIAL_TIMEOUT,
        );
        let session = match protocol {
            Protocol::Ossh => {
                let dialer = RealTcpDialer;
                inst.connect_session(&dialer)
                    .await
                    .map_err(|e| format!("connect_session: {e}"))?
            }
            Protocol::TlsOssh => {
                let dialer = TlsOsshDialer::new(Arc::new(entry.clone()), None);
                inst.connect_session(&dialer)
                    .await
                    .map_err(|e| format!("connect_session: {e}"))?
            }
            Protocol::UnfrontedMeek => {
                let mut dialer = MeekDialer::new(
                    Arc::new(entry.clone()),
                    false,
                    options.sni.clone(),
                );
                if let Some(host_mode) = options.host_mode {
                    dialer = dialer.with_host_mode(host_mode);
                }
                inst.connect_session(&dialer)
                    .await
                    .map_err(|e| format!("connect_session: {e}"))?
            }
            Protocol::UnfrontedMeekHttps => {
                let mut dialer = MeekDialer::new(
                    Arc::new(entry.clone()),
                    true,
                    options.sni.clone(),
                );
                if let Some(host_mode) = options.host_mode {
                    dialer = dialer.with_host_mode(host_mode);
                }
                inst.connect_session(&dialer)
                    .await
                    .map_err(|e| format!("connect_session: {e}"))?
            }
        };

        let mut chan = session
            .open_direct_tcpip("ip-api.com", 80)
            .await
            .map_err(|e| format!("open_direct_tcpip: {e}"))?;
        chan.write_all(b"GET /json HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("write request: {e}"))?;
        chan.flush()
            .await
            .map_err(|e| format!("flush request: {e}"))?;

        let mut response = Vec::new();
        chan.read_to_end(&mut response)
            .await
            .map_err(|e| format!("read response: {e}"))?;
        let _ = tokio::time::timeout(Duration::from_secs(2), session.disconnect()).await;

        let body = decode_http_body(&response)?;
        let text = String::from_utf8_lossy(&body);
        let start = text
            .find('{')
            .ok_or_else(|| "response body has no JSON object".to_string())?;
        let end = text
            .rfind('}')
            .ok_or_else(|| "response body has no closing JSON brace".to_string())?;
        if end < start {
            return Err("malformed JSON response".to_string());
        }
        let value: serde_json::Value = serde_json::from_str(&text[start..=end])
            .map_err(|e| format!("parse JSON: {e}"))?;
        let country_code = value
            .get("countryCode")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing countryCode".to_string())?
            .to_string();
        let country = value
            .get("country")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing country".to_string())?
            .to_string();
        let query = value
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing query".to_string())?
            .to_string();
        Ok(ExitInfo {
            country_code,
            country,
            query,
        })
    };

    match tokio::time::timeout(ATTEMPT_TIMEOUT, work).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "attempt timed out after {}s",
            ATTEMPT_TIMEOUT.as_secs()
        )),
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_http_body(response: &[u8]) -> Result<Vec<u8>, String> {
    let header_end = find_bytes(response, b"\r\n\r\n")
        .ok_or_else(|| "response missing header terminator".to_string())?;
    let headers = String::from_utf8_lossy(&response[..header_end]);
    let body = &response[header_end + 4..];
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in headers.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "transfer-encoding" => {
                    chunked = value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
                }
                "content-length" => {
                    content_length = value.parse::<usize>().ok();
                }
                _ => {}
            }
        }
    }
    if chunked {
        let mut out = Vec::new();
        let mut pos = 0usize;
        loop {
            let line_rel = find_bytes(&body[pos..], b"\r\n")
                .ok_or_else(|| "malformed chunked body".to_string())?;
            let line_end = pos + line_rel;
            let line = std::str::from_utf8(&body[pos..line_end])
                .map_err(|_| "invalid chunk size line".to_string())?;
            let size_part = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_part, 16)
                .map_err(|_| "invalid chunk size".to_string())?;
            pos = line_end + 2;
            if size == 0 {
                break;
            }
            if pos + size + 2 > body.len() {
                return Err("truncated chunked body".to_string());
            }
            out.extend_from_slice(&body[pos..pos + size]);
            pos += size;
            if &body[pos..pos + 2] != b"\r\n" {
                return Err("malformed chunk terminator".to_string());
            }
            pos += 2;
        }
        return Ok(out);
    }
    if let Some(length) = content_length {
        if body.len() < length {
            return Err("truncated response body".to_string());
        }
        return Ok(body[..length].to_vec());
    }
    Ok(body.to_vec())
}

async fn run_region(
    entries: &[ServerEntry],
    region: &str,
    protocol: Protocol,
    options: &LiveDialOptions,
) -> Result<LiveResult, String> {
    let candidates = filter_entries(entries, Some(region), protocol);
    if candidates.is_empty() {
        return Err(format!(
            "no {protocol}-capable entries for region {region}"
        ));
    }
    let total = candidates.len().min(MAX_ATTEMPTS);
    let mut last_error = String::new();
    for (idx, entry) in candidates.into_iter().take(MAX_ATTEMPTS).enumerate() {
        let diag = entry
            .diagnostic_id()
            .unwrap_or_else(|| "unknown".to_string());
        println!(
            "[{region}] trying entry {}/{} diag={diag} sni={} host={}",
            idx + 1,
            total,
            options.sni.as_deref().unwrap_or("none"),
            match options.host_mode {
                Some(MeekHostHeaderMode::Ip) => "ip",
                Some(MeekHostHeaderMode::Sni) => "sni",
                None => "default",
            }
        );
        match attempt_entry(region, entry, idx, protocol, options).await {
            Ok(info) => {
                println!(
                    "[{region}] OK entry={}/{} diag={diag} countryCode={} country={} query={}",
                    idx + 1,
                    total,
                    info.country_code,
                    info.country,
                    info.query
                );
                return Ok(LiveResult {
                    region: region.to_string(),
                    country_code: info.country_code,
                    country: info.country,
                    query: info.query,
                });
            }
            Err(err) => {
                println!("[{region}] entry={}/{} diag={diag} failed: {err}", idx + 1, total);
                last_error = err;
            }
        }
    }
    Err(format!(
        "all {} attempts failed (last error: {last_error})",
        total
    ))
}

struct LiveArgs {
    region_a: String,
    region_b: String,
    protocol: Protocol,
    list_file: Option<String>,
    sni: Option<String>,
    host_mode: Option<MeekHostHeaderMode>,
}

fn parse_sni_arg(value: &str) -> Result<Option<String>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("--sni requires a non-empty value or `none`".to_string());
    }
    if trimmed.eq_ignore_ascii_case("none") {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn parse_host_mode_arg(value: &str) -> Result<MeekHostHeaderMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "ip" => Ok(MeekHostHeaderMode::Ip),
        "sni" => Ok(MeekHostHeaderMode::Sni),
        other => Err(format!(
            "invalid --host value `{other}` (expected `ip` or `sni`)"
        )),
    }
}

fn parse_live_args(args: &[String]) -> Result<LiveArgs, String> {
    let mut positional = Vec::new();
    let mut protocol = Protocol::Ossh;
    let mut list_file = None;
    let mut sni = None;
    let mut host_mode = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--protocol" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| "--protocol requires a value".to_string())?;
            protocol = parse_protocol_arg(value)?;
        } else if let Some(value) = arg.strip_prefix("--protocol=") {
            protocol = parse_protocol_arg(value)?;
        } else if arg == "--list-file" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| "--list-file requires a path".to_string())?;
            if value.is_empty() {
                return Err("--list-file requires a non-empty path".to_string());
            }
            list_file = Some(value.clone());
        } else if let Some(value) = arg.strip_prefix("--list-file=") {
            if value.is_empty() {
                return Err("--list-file requires a non-empty path".to_string());
            }
            list_file = Some(value.to_string());
        } else if arg == "--sni" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| "--sni requires a value".to_string())?;
            sni = Some(parse_sni_arg(value)?);
        } else if let Some(value) = arg.strip_prefix("--sni=") {
            sni = Some(parse_sni_arg(value)?);
        } else if arg == "--host" {
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| "--host requires a value".to_string())?;
            host_mode = Some(parse_host_mode_arg(value)?);
        } else if let Some(value) = arg.strip_prefix("--host=") {
            host_mode = Some(parse_host_mode_arg(value)?);
        } else if arg.starts_with("--") {
            return Err(format!("unknown option: {arg}"));
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    let region_a = positional
        .first()
        .map(|r| r.trim().to_ascii_uppercase())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "US".to_string());
    let region_b = positional
        .get(1)
        .map(|r| r.trim().to_ascii_uppercase())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "DE".to_string());
    Ok(LiveArgs {
        region_a,
        region_b,
        protocol,
        list_file,
        sni: sni.flatten(),
        host_mode,
    })
}

fn parse_protocol_arg(value: &str) -> Result<Protocol, String> {
    match value.trim().to_ascii_uppercase().as_str() {
        "OSSH" => Ok(Protocol::Ossh),
        "TLS-OSSH" => Ok(Protocol::TlsOssh),
        "UNFRONTED-MEEK-OSSH" | "UNFRONTED-MEEK" => Ok(Protocol::UnfrontedMeek),
        "UNFRONTED-MEEK-HTTPS-OSSH" => Ok(Protocol::UnfrontedMeekHttps),
        other => Err(format!(
            "unsupported protocol `{other}` (expected OSSH, TLS-OSSH, UNFRONTED-MEEK-OSSH, or UNFRONTED-MEEK-HTTPS-OSSH)"
        )),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_live_args(&raw_args) {
        Ok(args) => args,
        Err(err) => {
            println!("LIVE_DUAL FAIL args error: {err}");
            println!(
                "usage: live_dual [regionA] [regionB] [--protocol OSSH|TLS-OSSH|UNFRONTED-MEEK-OSSH|UNFRONTED-MEEK-HTTPS-OSSH] [--list-file <path>] [--sni <name|none>] [--host ip|sni]"
            );
            std::process::exit(2);
        }
    };
    let options = LiveDialOptions {
        sni: args.sni.clone(),
        host_mode: args.host_mode,
    };
    let region_a = args.region_a;
    let region_b = args.region_b;
    let protocol = args.protocol;

    let parsed = if let Some(path) = &args.list_file {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                println!("LIVE_DUAL FAIL server list error: failed to read list file: {err}");
                std::process::exit(2);
            }
        };
        match verify_and_parse(&bytes, DEFAULT_SIGNATURE_PUBLIC_KEY) {
            Ok(parsed) => parsed,
            Err(err) => {
                println!("LIVE_DUAL FAIL server list error: {err}");
                std::process::exit(2);
            }
        }
    } else {
        match download_server_list(
            DEFAULT_SERVER_LIST_URL,
            DEFAULT_SIGNATURE_PUBLIC_KEY,
            DOWNLOAD_TIMEOUT,
        )
        .await
        {
            Ok(parsed) => parsed,
            Err(err) => {
                println!("LIVE_DUAL FAIL server list error: {err}");
                std::process::exit(2);
            }
        }
    };

    println!(
        "server_list entries={} skipped={}",
        parsed.entries.len(),
        parsed.skipped
    );
    println!("protocol {protocol}");
    let counts = region_counts(&parsed.entries);
    let summary: Vec<String> = counts
        .iter()
        .map(|(region, count)| format!("{region}={count}"))
        .collect();
    println!("regions {}", summary.join(" "));
    println!(
        "selected regions=({region_a}, {region_b}) max_attempts={MAX_ATTEMPTS} attempt_timeout={}s",
        ATTEMPT_TIMEOUT.as_secs()
    );
    println!(
        "meek_options sni={} host={}",
        options.sni.as_deref().unwrap_or("none"),
        match options.host_mode {
            Some(MeekHostHeaderMode::Ip) => "ip",
            Some(MeekHostHeaderMode::Sni) => "sni",
            None => "default",
        }
    );

    let (res_a, res_b) = tokio::join!(
        run_region(&parsed.entries, &region_a, protocol, &options),
        run_region(&parsed.entries, &region_b, protocol, &options)
    );

    let mut ok = true;
    match res_a {
        Ok(result) => println!(
            "REGION {} PASS countryCode={} country={} query={}",
            result.region, result.country_code, result.country, result.query
        ),
        Err(err) => {
            println!("REGION {region_a} FAIL {err}");
            ok = false;
        }
    }
    match res_b {
        Ok(result) => println!(
            "REGION {} PASS countryCode={} country={} query={}",
            result.region, result.country_code, result.country, result.query
        ),
        Err(err) => {
            println!("REGION {region_b} FAIL {err}");
            ok = false;
        }
    }

    if ok {
        println!("LIVE_DUAL PASS regions=({region_a},{region_b})");
    } else {
        println!("LIVE_DUAL FAIL regions=({region_a},{region_b})");
        std::process::exit(1);
    }
}
