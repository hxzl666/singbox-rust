//! Minimal Clash-compatible REST HTTP/1.1 API (`experimental.clash_api`).
//!
//! Implemented endpoints:
//! - `GET /` — hello JSON
//! - `GET /version` — `{"version": ..., "premium": true}`
//! - `GET /configs` — inbound ports (`port`, `socks-port`, `redir-port`, `tproxy-port`, `mixed-port`),
//!   `allow-lan`, `bind-address`, live `mode`, `log-level`, `ipv6`
//! - `PATCH /configs` — validates and updates live `mode` (`rule` | `global` | `direct`), shared
//!   with `Router` so mode changes actively affect routing decisions
//! - `GET /proxies` & `GET /proxies/{name}` — live registry view (`all`/`now` read from real
//!   `selector`/`urltest` accessors; `now` omitted when inaccessible, never fabricated)
//! - `PUT /proxies/{name}` — switches active outbound on `selector` groups (400 for non-selectors)
//! - `GET /rules` — rules reflected from `route.rules` (or `[]`)
//! - `GET /group`, `GET|PUT /group/{name}` — selector/urltest groups
//! - `GET /proxies/{name}/delay`, `GET /group/{name}/delay` — real HTTP
//!   probe through the outbound (dial + optional TLS + HTTP GET, status
//!   line read); never a TCP-only number reported as HTTP delay
//! - `GET /providers/proxies`, `GET /providers/rules` — empty (no provider
//!   concept in this kernel's config model; truthful empty, not faked data)
//! - `GET /dns/query?name=&type=` — real DNS exchange via the router's
//!   DNS client
//! - `GET /traffic` — real measured upload/download rate (`{"up", "down"}`
//!   in bytes/sec) from metered TCP relay totals; supports both plain HTTP
//!   (sampled delta since previous call, first call `0/0`) and RFC6455
//!   WebSocket streaming (1s interval, per-WS-connection delta)
//! - `GET /connections` — live connection snapshot + cumulative global
//!   `uploadTotal`/`downloadTotal`; supports both plain HTTP and RFC6455
//!   WebSocket streaming (1s interval)
//! - `GET /connections/{id}` — single live connection snapshot (or 404)
//! - `DELETE /connections` — closes all live metered relays (204)
//! - `DELETE /connections/{id}` — closes a single live metered relay (204,
//!   or 404 if not found)
//! - `GET /ui/*` — static `external_ui` directory (traversal-guarded,
//!   served without auth like mihomo; when `external_ui` is missing or empty,
//!   auto-downloads and extracts `external_ui_download_url` or default
//!   metacubexd `gh-pages.zip` over direct HTTP/HTTPS with zip-slip/zip-bomb
//!   guards; `external_ui_download_detour` and `external_ui_http_client`
//!   remain explicit rejections)
//! - `OPTIONS *` — CORS preflight honoring `access_control_allow_origin` and
//!   `access_control_allow_private_network`
//!
//! Traffic & connection tracking approximations (explicit, never fabricated):
//! - Counted bytes come from metered TCP relays (`a -> b` upload, `b -> a`
//!   download), including QUIC/Hysteria2/TUIC TCP streams via
//!   `relay_split_counted`.
//! - NOT counted: UDP datagram paths, protocol-internal unmetered pumps
//!   (`relay_split_unmetered`, by design to avoid double counting),
//!   handshake/leftover bytes written before a relay starts, and DNS hijack.
//! - ShadowTLS unauthenticated probe splice is metered, so its bytes count
//!   as traffic.
//! - `/connections` metadata is approximate: the relay layer has no
//!   destination/inbound/outbound metadata, so `network` is `"tcp"` and
//!   unavailable metadata fields are empty strings (never fabricated).
//! - Plain `GET /traffic` returns a sampled delta rate over elapsed time
//!   since the prior call (first call returns `0/0`).
//!
//! Cache file (`experimental.cache_file`, incl. legacy `clash_api`
//! store_*/cache_file/cache_id migration via `crate::compat`): atomic
//! JSON store namespaced by `cache_id`, persisting mode, selector choices,
//! FakeIP mappings, and DNS cache (`store_dns`). Corrupt files are moved
//! aside, never silently discarded. On-disk format is this kernel's JSON,
//! not upstream bbolt.
//!
//! Explicitly unimplemented (`501 Not Implemented` JSON, never fake success):
//! - `PUT /configs` — config reload not implemented (API-01; was unconditional 204)
//! - `GET /logs`, `GET /memory` — WebSocket streaming not implemented
//!   (API-04; 501 also when `Upgrade: websocket` is sent, no write-only
//!   socket pretending to be a stream)

use crate::compat::ClashApiConfig as CompatClashConfig;
use crate::core::{
    arr_strict, is_valid_bare_host, parse_listen_ip, s_strict, u16_strict, Addr, Registry,
};
use crate::route::Router;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_WS_CLIENT_FRAME: usize = 64 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Default upstream sing-box 1.14 `external_ui_download_url` (metacubexd).
pub const DEFAULT_EXTERNAL_UI_DOWNLOAD_URL: &str =
    "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip";
const MAX_UI_ZIP_BYTES: usize = 32 * 1024 * 1024;
const MAX_UI_ZIP_ENTRIES: usize = 4096;
const MAX_UI_SINGLE_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_UI_TOTAL_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_UI_CONCURRENT_READS: usize = 8;

/// RAII concurrency permit backed by a shared `AtomicUsize` counter to bound
/// simultaneous `/ui/*` static file reads and resident response bodies until
/// the response finishes writing to the client socket.
struct UiReadPermit(Arc<std::sync::atomic::AtomicUsize>);

impl UiReadPermit {
    fn try_acquire(counter: &Arc<std::sync::atomic::AtomicUsize>, limit: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for UiReadPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Debug)]
enum UiReadError {
    TooLarge { max_bytes: usize },
    Io(std::io::Error),
}

fn read_bounded_reader<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
    initial_cap: usize,
) -> std::result::Result<Vec<u8>, UiReadError> {
    use std::io::Read as _;

    let mut body = Vec::with_capacity(initial_cap.min(max_bytes));
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut body)
        .map_err(UiReadError::Io)?;
    if body.len() > max_bytes {
        return Err(UiReadError::TooLarge { max_bytes });
    }
    Ok(body)
}

#[cfg(unix)]
fn open_verified_ui_file(root_c: &Path, file_c: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    // Caller must pass canonicalized paths with `file_c` contained in `root_c`.
    if !file_c.starts_with(root_c) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "ui file outside root",
        ));
    }

    // Record (dev, ino) via lstat before opening. Because `file_c` is already
    // canonical, a legitimate target has no symlink at the leaf; reject early
    // if the path was swapped to a symlink or non-regular file.
    let pre_meta = std::fs::symlink_metadata(file_c)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "ui target is not a regular file",
        ));
    }
    let pre_id = (pre_meta.dev(), pre_meta.ino());

    // Open with O_NOFOLLOW | O_NONBLOCK:
    // - O_NOFOLLOW atomically refuses a symlink planted at the final component.
    // - O_NONBLOCK avoids blocking if a FIFO was swapped in.
    // Once opened, the fd is permanently bound to its inode, so verifying the
    // opened fd below closes the TOCTOU window: any later path/symlink swaps
    // on disk cannot redirect reads from this fd.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file_c)?;

    // Verify the opened fd via fstat: must be a regular file and match the
    // pre-open (dev, ino) so any leaf swap between lstat and open is rejected.
    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened ui fd is not a regular file",
        ));
    }
    let fd_id = (fd_meta.dev(), fd_meta.ino());
    if fd_id != pre_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "ui file changed before open",
        ));
    }

    // Close the intermediate-directory-swap window: even with O_NOFOLLOW on the
    // leaf, an ancestor component under `root_c` could be replaced with a
    // symlink outside `root_c` before lstat/open.
    // On Linux, /proc/self/fd/<fd> reports the kernel dentry path of the opened
    // fd directly, so checking containment in `root_c` defeats swap-and-swap-back.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd as _;
        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        let resolved_fd_path = std::fs::read_link(&fd_link)?;
        if !resolved_fd_path.starts_with(root_c) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "opened ui fd escaped root",
            ));
        }
    }

    // Re-canonicalize `file_c` and confirm it still stays under `root_c` with
    // the exact same (dev, ino) as the opened fd. This protects non-Linux Unix
    // (without /proc) and adds defense-in-depth on Linux: if an intermediate
    // directory was swapped out before open, either `post_c` now resolves
    // outside `root_c` (rejected), or if swapped back after open, the in-root
    // target has a different (dev, ino) than `fd_id` (rejected).
    let post_c = file_c.canonicalize()?;
    if !post_c.starts_with(root_c) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "re-canonicalized ui path escaped root",
        ));
    }
    let post_meta = std::fs::symlink_metadata(&post_c)?;
    if !post_meta.is_file() || (post_meta.dev(), post_meta.ino()) != fd_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened ui fd does not match canonical target",
        ));
    }

    Ok(file)
}

fn read_ui_file_bounded(
    file: std::fs::File,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, UiReadError> {
    let meta = file.metadata().map_err(UiReadError::Io)?;
    if !meta.is_file() {
        return Err(UiReadError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(UiReadError::TooLarge { max_bytes });
    }
    let cap = usize::try_from(meta.len()).unwrap_or(max_bytes);
    read_bounded_reader(file, max_bytes, cap)
}

// ---------------------------------------------------------------------------
// External UI auto-download & safe pure-Rust ZIP extraction
// ---------------------------------------------------------------------------

fn read_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn read_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn find_zip_eocd(data: &[u8]) -> Result<usize> {
    if data.len() < 22 {
        return Err(anyhow!(
            "invalid zip: archive too short ({} bytes)",
            data.len()
        ));
    }
    let min_off = data.len().saturating_sub(22 + 65_535);
    for i in (min_off..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(data, i + 20) as usize;
            if i + 22 + comment_len == data.len() {
                return Ok(i);
            }
        }
    }
    Err(anyhow!(
        "invalid zip: end of central directory record not found"
    ))
}

/// Validate a ZIP entry path and convert it into a safe relative `PathBuf`.
/// Rejects parent traversal (`..`), absolute paths, backslashes, NUL bytes,
/// and Windows drive prefixes.
fn sanitize_zip_entry_path(name: &str) -> Result<(PathBuf, bool)> {
    if name.is_empty() {
        return Err(anyhow!("invalid zip: empty entry name"));
    }
    if name.contains('\0') {
        return Err(anyhow!("zip slip rejected: entry name contains NUL byte"));
    }
    if name.contains('\\') {
        return Err(anyhow!(
            "zip slip rejected: entry '{name}' contains backslash"
        ));
    }
    if name.starts_with('/') {
        return Err(anyhow!(
            "zip slip rejected: entry '{name}' is an absolute path"
        ));
    }
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return Err(anyhow!(
            "zip slip rejected: entry '{name}' contains drive prefix"
        ));
    }
    let is_dir = name.ends_with('/');
    let mut rel = PathBuf::new();
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(anyhow!(
                "zip slip rejected: entry '{name}' contains parent directory traversal"
            ));
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(_)), None) => rel.push(seg),
            _ => {
                return Err(anyhow!(
                    "zip slip rejected: entry '{name}' contains non-normal path segment '{seg}'"
                ));
            }
        }
    }
    Ok((rel, is_dir))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const UI_TMP_DIR_MAX_ATTEMPTS: usize = 32;

fn create_private_ui_tmp_dir(parent: &Path, base_name: &str) -> Result<TempDirGuard> {
    create_private_ui_tmp_dir_with_namer(parent, UI_TMP_DIR_MAX_ATTEMPTS, |_| {
        let mut rand_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
        format!(".{base_name}.tmp-{}", hex::encode(rand_bytes))
    })
}

fn create_private_ui_tmp_dir_with_namer<F>(
    parent: &Path,
    max_attempts: usize,
    mut next_name: F,
) -> Result<TempDirGuard>
where
    F: FnMut(usize) -> String,
{
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        let name = next_name(attempt);
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(anyhow!("invalid external_ui temp dir name '{name}'"));
        }
        let candidate = parent.join(&name);
        // Non-recursive DirBuilder issues an atomic mkdir (same as create_dir,
        // never follows pre-existing symlinks) with private 0700 mode on Unix.
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                let meta = std::fs::symlink_metadata(&candidate)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(anyhow!(
                        "external_ui temp dir '{}' is not a real directory",
                        candidate.display()
                    ));
                }
                let guard = TempDirGuard(candidate);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if (meta.permissions().mode() & 0o777) != 0o700 {
                        std::fs::set_permissions(&guard.0, std::fs::Permissions::from_mode(0o700))?;
                    }
                }
                return Ok(guard);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(anyhow!(
        "failed to create unique external_ui temp dir in '{}' after {attempts} attempts",
        parent.display()
    ))
}

#[cfg(test)]
static UI_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn extract_zip_to_dir(data: &[u8], target_dir: &Path) -> Result<usize> {
    extract_zip_to_dir_with_limits(
        data,
        target_dir,
        MAX_UI_ZIP_ENTRIES,
        MAX_UI_SINGLE_FILE_BYTES,
        MAX_UI_TOTAL_UNCOMPRESSED_BYTES,
    )
}

fn extract_zip_to_dir_with_limits(
    data: &[u8],
    target_dir: &Path,
    max_entries: usize,
    max_single_file: usize,
    max_total_uncompressed: usize,
) -> Result<usize> {
    use std::io::Read as _;

    let eocd_pos = find_zip_eocd(data)?;
    let disk_num = read_u16_le(data, eocd_pos + 4);
    let cd_disk = read_u16_le(data, eocd_pos + 6);
    let entries_disk = read_u16_le(data, eocd_pos + 8);
    let total_entries = read_u16_le(data, eocd_pos + 10);
    let cd_size = read_u32_le(data, eocd_pos + 12) as usize;
    let cd_offset = read_u32_le(data, eocd_pos + 16) as usize;

    if disk_num != 0 || cd_disk != 0 || entries_disk != total_entries {
        return Err(anyhow!(
            "invalid zip: multi-disk archives are not supported"
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX as usize || cd_offset == u32::MAX as usize {
        return Err(anyhow!("invalid zip: ZIP64 archives are not supported"));
    }
    if (total_entries as usize) > max_entries {
        return Err(anyhow!(
            "zip bomb rejected: {total_entries} entries exceeds limit ({max_entries})"
        ));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_pos)
        .ok_or_else(|| anyhow!("invalid zip: central directory out of bounds"))?;

    let resolved_target = if target_dir.exists() {
        target_dir
            .canonicalize()
            .unwrap_or_else(|_| target_dir.to_path_buf())
    } else {
        target_dir.to_path_buf()
    };
    let parent = match resolved_target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)?;
    let base_name = resolved_target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("external_ui");
    let _cleanup = create_private_ui_tmp_dir(&parent, base_name)?;
    let tmp_dir = _cleanup.0.clone();

    let mut pos = cd_offset;
    let mut total_uncompressed: usize = 0;
    let mut extracted_files: usize = 0;

    for _ in 0..total_entries {
        if pos.checked_add(46).is_none_or(|end| end > cd_end) {
            return Err(anyhow!("invalid zip: truncated central directory entry"));
        }
        if &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(anyhow!(
                "invalid zip: bad central directory header signature"
            ));
        }
        let version_made_by = read_u16_le(data, pos + 4);
        let flags = read_u16_le(data, pos + 8);
        let method = read_u16_le(data, pos + 10);
        let expected_crc = read_u32_le(data, pos + 16);
        let comp_size = read_u32_le(data, pos + 20) as usize;
        let uncomp_size = read_u32_le(data, pos + 24) as usize;
        let name_len = read_u16_le(data, pos + 28) as usize;
        let extra_len = read_u16_le(data, pos + 30) as usize;
        let comment_len = read_u16_le(data, pos + 32) as usize;
        let ext_attr = read_u32_le(data, pos + 38);
        let lh_offset = read_u32_le(data, pos + 42) as usize;

        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| anyhow!("invalid zip: entry name out of bounds"))?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| anyhow!("invalid zip: entry extra/comment out of bounds"))?;
        let name = std::str::from_utf8(&data[name_start..name_end])
            .map_err(|_| anyhow!("invalid zip: entry name is not valid UTF-8"))?;
        pos = next_pos;

        if (flags & 0x0001) != 0 {
            return Err(anyhow!(
                "invalid zip: encrypted entry '{name}' is not supported"
            ));
        }
        // Reject Unix symlinks (host OS 3, mode S_IFLNK = 0o120000).
        if (version_made_by >> 8) == 3 && ((ext_attr >> 16) & 0o170000) == 0o120000 {
            return Err(anyhow!(
                "zip slip rejected: entry '{name}' is a symbolic link"
            ));
        }

        let (rel, is_dir) = sanitize_zip_entry_path(name)?;
        if is_dir {
            if !rel.as_os_str().is_empty() {
                std::fs::create_dir_all(tmp_dir.join(&rel))?;
            }
            continue;
        }
        if rel.as_os_str().is_empty() {
            continue;
        }

        if uncomp_size > max_single_file {
            return Err(anyhow!(
                "zip bomb rejected: entry '{name}' ({uncomp_size} bytes) exceeds single-file limit ({max_single_file})"
            ));
        }
        if total_uncompressed
            .checked_add(uncomp_size)
            .is_none_or(|t| t > max_total_uncompressed)
        {
            return Err(anyhow!(
                "zip bomb rejected: archive uncompressed size exceeds limit ({max_total_uncompressed} bytes)"
            ));
        }

        if lh_offset.checked_add(30).is_none_or(|e| e > cd_offset) {
            return Err(anyhow!(
                "invalid zip: local file header out of bounds for '{name}'"
            ));
        }
        if &data[lh_offset..lh_offset + 4] != b"PK\x03\x04" {
            return Err(anyhow!(
                "invalid zip: bad local file header signature for '{name}'"
            ));
        }
        let lh_name_len = read_u16_le(data, lh_offset + 26) as usize;
        let lh_extra_len = read_u16_le(data, lh_offset + 28) as usize;
        let data_start = lh_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(lh_name_len))
            .and_then(|v| v.checked_add(lh_extra_len))
            .ok_or_else(|| anyhow!("invalid zip: local data offset overflow for '{name}'"))?;
        let data_end = data_start
            .checked_add(comp_size)
            .filter(|&e| e <= cd_offset)
            .ok_or_else(|| anyhow!("invalid zip: compressed data out of bounds for '{name}'"))?;
        let compressed = &data[data_start..data_end];

        let remaining_budget = max_total_uncompressed - total_uncompressed;
        let entry_limit = max_single_file.min(remaining_budget);

        let content: Vec<u8> = match method {
            0 => {
                if comp_size != uncomp_size {
                    return Err(anyhow!(
                        "invalid zip: stored entry '{name}' size mismatch ({comp_size} vs {uncomp_size})"
                    ));
                }
                if comp_size > entry_limit {
                    return Err(anyhow!(
                        "zip bomb rejected: entry '{name}' exceeds size limit"
                    ));
                }
                compressed.to_vec()
            }
            8 => {
                // Bound actual decompressed bytes regardless of declared header size.
                let mut dec = flate2::read::DeflateDecoder::new(compressed)
                    .take((entry_limit as u64).saturating_add(1));
                let mut out = Vec::with_capacity(uncomp_size.min(entry_limit).min(64 * 1024));
                dec.read_to_end(&mut out)
                    .map_err(|e| anyhow!("invalid zip: deflate failed for '{name}': {e}"))?;
                if out.len() > entry_limit {
                    return Err(anyhow!(
                        "zip bomb rejected: deflated entry '{name}' exceeds size limit ({entry_limit} bytes)"
                    ));
                }
                if out.len() != uncomp_size {
                    return Err(anyhow!(
                        "invalid zip: entry '{name}' uncompressed size mismatch (got {}, expected {uncomp_size})",
                        out.len()
                    ));
                }
                out
            }
            other => {
                return Err(anyhow!(
                    "invalid zip: entry '{name}' uses unsupported compression method {other}"
                ));
            }
        };

        let mut crc = flate2::Crc::new();
        crc.update(&content);
        if crc.sum() != expected_crc {
            return Err(anyhow!("invalid zip: CRC-32 mismatch for entry '{name}'"));
        }

        total_uncompressed += content.len();
        extracted_files += 1;

        let dst = tmp_dir.join(&rel);
        if let Some(dst_parent) = dst.parent() {
            std::fs::create_dir_all(dst_parent)?;
        }
        std::fs::write(&dst, &content)?;
    }

    if extracted_files == 0 {
        return Err(anyhow!("invalid zip: archive contains no files"));
    }

    // Unwrap a single top-level directory (GitHub archive zip convention, e.g.
    // `metacubexd-gh-pages/index.html` -> `external_ui/index.html`).
    let top_entries: Vec<std::fs::DirEntry> =
        std::fs::read_dir(&tmp_dir)?.collect::<std::result::Result<Vec<_>, _>>()?;
    let src_dir = if top_entries.len() == 1 && top_entries[0].file_type()?.is_dir() {
        top_entries[0].path()
    } else {
        tmp_dir.clone()
    };

    if let Err(first_err) = std::fs::rename(&src_dir, &resolved_target) {
        // Fallback when target is an existing empty directory on filesystems
        // where rename over an existing directory is disallowed.
        let still_empty = resolved_target.is_dir()
            && std::fs::read_dir(&resolved_target)
                .map(|mut d| d.next().is_none())
                .unwrap_or(false);
        if still_empty {
            std::fs::remove_dir(&resolved_target)?;
            std::fs::rename(&src_dir, &resolved_target)?;
        } else {
            return Err(first_err.into());
        }
    }

    Ok(extracted_files)
}

fn dir_needs_ui_download(target: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(anyhow!("stat '{}': {e}", target.display())),
        Ok(meta) => {
            let is_dir = if meta.file_type().is_symlink() {
                std::fs::metadata(target)
                    .map_err(|e| anyhow!("stat symlink '{}': {e}", target.display()))?
                    .is_dir()
            } else {
                meta.is_dir()
            };
            if !is_dir {
                return Err(anyhow!(
                    "external_ui '{}' exists and is not a directory",
                    target.display()
                ));
            }
            let mut entries = std::fs::read_dir(target)
                .map_err(|e| anyhow!("read_dir '{}': {e}", target.display()))?;
            Ok(entries.next().is_none())
        }
    }
}

fn download_and_extract_external_ui(target: &Path, url: &str) -> Result<bool> {
    if !dir_needs_ui_download(target)? {
        return Ok(false);
    }
    tracing::info!(
        "clash_api: downloading external_ui from '{url}' to '{}'",
        target.display()
    );
    let zip_bytes = crate::route::fetch_http_url_blocking(url, MAX_UI_ZIP_BYTES)
        .map_err(|e| anyhow!("fetch '{url}': {e}"))?;
    let files = extract_zip_to_dir(&zip_bytes, target)?;
    tracing::info!(
        "clash_api: extracted {files} external_ui files to '{}'",
        target.display()
    );
    Ok(true)
}

// ---------------------------------------------------------------------------
// Cache store
// ---------------------------------------------------------------------------

use crate::cache_bbolt::{
    BboltReader, BboltTree, BboltWriter, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, MIN_PAGE_SIZE,
};

#[derive(Default, Clone)]
pub struct CacheNamespace {
    pub mode: Option<String>,
    pub selected: HashMap<String, String>,
    pub fakeip: HashMap<String, String>,
    /// `experimental.cache_file.store_dns` snapshot (versioned JSON value,
    /// superseded by native upstream `dns_cache` bbolt wire format in C4).
    pub dns: Option<Value>,
}

const CACHE_TMP_FILE_MAX_ATTEMPTS: usize = 32;

pub(crate) fn bbolt_clash_mode_key(cache_id: &str) -> Vec<u8> {
    if cache_id.is_empty() {
        b"default".to_vec()
    } else {
        let mut k = Vec::with_capacity(1 + cache_id.len());
        k.push(0);
        k.extend_from_slice(cache_id.as_bytes());
        k
    }
}

pub(crate) fn bbolt_container_bucket<'a>(
    tree: &'a BboltTree,
    cache_id: &str,
) -> Option<&'a BboltTree> {
    if cache_id.is_empty() {
        Some(tree)
    } else {
        let mut k = Vec::with_capacity(1 + cache_id.len());
        k.push(0);
        k.extend_from_slice(cache_id.as_bytes());
        tree.get_bucket(&k)
    }
}

pub(crate) fn bbolt_ensure_container_bucket<'a>(
    tree: &'a mut BboltTree,
    cache_id: &str,
) -> &'a mut BboltTree {
    if cache_id.is_empty() {
        tree
    } else {
        let mut k = Vec::with_capacity(1 + cache_id.len());
        k.push(0);
        k.extend_from_slice(cache_id.as_bytes());
        tree.ensure_bucket(k)
    }
}

fn default_os_pagesize() -> usize {
    #[cfg(unix)]
    {
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if let Ok(u) = usize::try_from(ps) {
            if u.is_power_of_two() && (MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&u) {
                return u;
            }
        }
    }
    DEFAULT_PAGE_SIZE
}

fn unique_aside_path(base: &Path, suffix: &str) -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let first = PathBuf::from(format!("{}.{suffix}-{ts}", base.display()));
    if !first.exists() {
        return first;
    }
    for n in 1u32..1000 {
        let cand = PathBuf::from(format!("{}.{suffix}-{ts}-{n}", base.display()));
        if !cand.exists() {
            return cand;
        }
    }
    first
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn create_private_cache_tmp_file(target: &Path) -> Result<(PathBuf, std::fs::File)> {
    for _ in 0..CACHE_TMP_FILE_MAX_ATTEMPTS {
        let mut rand_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
        let mut candidate_os = target.as_os_str().to_os_string();
        candidate_os.push(".tmp-");
        candidate_os.push(hex::encode(rand_bytes));
        let candidate = PathBuf::from(candidate_os);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(anyhow!(
        "failed to create unique cache temp file for '{}' after {} attempts",
        target.display(),
        CACHE_TMP_FILE_MAX_ATTEMPTS
    ))
}

struct CacheInner {
    tree: BboltTree,
    pagesize: usize,
    last_txid: u64,
}

pub struct CacheStore {
    path: PathBuf,
    cache_id: String,
    readonly: bool,
    inner: Mutex<CacheInner>,
    /// Serializes flush(): preserves write/rename ordering so concurrent
    /// updates cannot race and overwrite a newer snapshot with an older one.
    flush_lock: Mutex<()>,
    /// Optional sibling `<path>.lock` holding non-blocking `flock(LOCK_EX | LOCK_NB)`
    /// during active `Engine::run()` to prevent concurrent writer clobbering.
    process_lock: Mutex<Option<std::fs::File>>,
}

impl CacheStore {
    pub fn open(path: &str, cache_id: &str) -> Result<Arc<Self>> {
        Self::open_with_mode(path, cache_id, false)
    }

    /// Read-only open used by `engine::check()`: inspects existing cache data
    /// without ever creating, migrating, renaming, locking, or flushing files.
    pub fn open_readonly(path: &str, cache_id: &str) -> Result<Arc<Self>> {
        Self::open_with_mode(path, cache_id, true)
    }

    fn open_with_mode(path: &str, cache_id: &str, readonly: bool) -> Result<Arc<Self>> {
        let p = PathBuf::from(path);
        let mut tree = BboltTree::new();
        let mut pagesize = default_os_pagesize();
        let mut last_txid: u64 = 1;
        let mut migrated_from_legacy_json = false;

        if p.exists() {
            match std::fs::read(&p) {
                Ok(raw) if !raw.is_empty() => match BboltReader::parse(&raw) {
                    Ok(bf) => {
                        tree = bf.root;
                        pagesize = bf.pagesize;
                        last_txid = bf.txid;
                    }
                    Err(bbolt_err) => match parse_legacy_json_cache(&raw) {
                        Ok(legacy_ns) => {
                            tree = legacy_json_to_bbolt_tree(&legacy_ns);
                            migrated_from_legacy_json = true;
                        }
                        Err(_) => {
                            if readonly {
                                tracing::warn!(
                                    "cache_file {} corrupt ({bbolt_err}); check mode skips moving file aside",
                                    p.display()
                                );
                            } else {
                                let aside = unique_aside_path(&p, "corrupt");
                                let _ = std::fs::rename(&p, &aside);
                                tracing::warn!(
                                    "cache_file {} corrupt ({bbolt_err}); moved to {}, starting empty",
                                    p.display(),
                                    aside.display()
                                );
                            }
                        }
                    },
                },
                Ok(_) => {}
                Err(e) => return Err(anyhow!("cache_file {} unreadable: {e}", p.display())),
            }
        }

        let store = Arc::new(Self {
            path: p.clone(),
            cache_id: cache_id.to_string(),
            readonly,
            inner: Mutex::new(CacheInner {
                tree,
                pagesize,
                last_txid,
            }),
            flush_lock: Mutex::new(()),
            process_lock: Mutex::new(None),
        });

        if migrated_from_legacy_json && !readonly {
            let bak = unique_aside_path(&p, "json.bak");
            if let Err(e) = std::fs::rename(&p, &bak) {
                tracing::warn!(
                    "cache_file {}: failed to backup legacy JSON to {}: {e}",
                    p.display(),
                    bak.display()
                );
            } else {
                tracing::info!(
                    "cache_file {}: migrated legacy JSON cache to bbolt v2 (backup saved at {})",
                    p.display(),
                    bak.display()
                );
            }
            if let Err(e) = store.flush() {
                tracing::warn!(
                    "cache_file {}: failed to flush migrated bbolt cache: {e}",
                    p.display()
                );
            }
        }

        Ok(store)
    }

    /// Acquire a non-blocking exclusive `flock` on sibling `<path>.lock` during
    /// `Engine::run()` so two live processes do not clobber the same `cache.db`.
    pub fn acquire_process_lock(&self) -> Result<()> {
        if self.readonly {
            return Ok(());
        }
        let mut guard = self.process_lock.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            use std::os::unix::io::AsRawFd as _;
            if let Some(parent) = self.path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut lock_os = self.path.as_os_str().to_os_string();
            lock_os.push(".lock");
            let lock_path = PathBuf::from(lock_os);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .map_err(|e| anyhow!("cache_file lock {}: {e}", lock_path.display()))?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(anyhow!(
                    "cache_file {} is already locked by another process ({err})",
                    self.path.display()
                ));
            }
            *guard = Some(file);
        }
        Ok(())
    }

    pub fn cache_id(&self) -> &str {
        &self.cache_id
    }

    pub(crate) fn is_readonly(&self) -> bool {
        self.readonly
    }

    pub(crate) fn load_rule_set_raw(&self, tag: &str) -> Option<Vec<u8>> {
        self.with_tree(|tree| {
            bbolt_container_bucket(tree, &self.cache_id)?
                .get_bucket(b"rule_set")?
                .get_value(tag.as_bytes())
                .map(|b| b.to_vec())
        })
    }

    pub(crate) fn save_rule_set_raw(&self, tag: &str, raw: Vec<u8>) -> Result<()> {
        if self.readonly {
            return Ok(());
        }
        let cid = self.cache_id.clone();
        let tag_bytes = tag.as_bytes().to_vec();
        self.mutate_tree_and_flush(|tree| {
            bbolt_ensure_container_bucket(tree, &cid)
                .ensure_bucket(b"rule_set")
                .set_value(tag_bytes, raw);
        })
    }

    pub(crate) fn with_tree<R>(&self, f: impl FnOnce(&BboltTree) -> R) -> R {
        let g = self.inner.lock().unwrap();
        f(&g.tree)
    }

    pub(crate) fn mutate_tree_and_flush(&self, f: impl FnOnce(&mut BboltTree)) -> Result<()> {
        {
            let mut g = self.inner.lock().unwrap();
            f(&mut g.tree);
        }
        self.flush()
    }

    pub fn namespace(&self) -> CacheNamespace {
        let g = self.inner.lock().unwrap();
        let tree = &g.tree;
        let mut ns = CacheNamespace::default();

        // 1. Root-level `clash_mode` bucket: key = "default" or "\x00<cache_id>".
        let mode_key = bbolt_clash_mode_key(&self.cache_id);
        if let Some(val) = tree.get_bucket(b"clash_mode").and_then(|b| b.get_value(&mode_key)) {
            if let Ok(s) = std::str::from_utf8(val) {
                ns.mode = Some(s.to_string());
            }
        }

        // 2. Container-scoped `selected` bucket (root when cache_id=="", else "\x00<cache_id>").
        if let Some(container) = bbolt_container_bucket(tree, &self.cache_id) {
            if let Some(sel) = container.get_bucket(b"selected") {
                for (k, v) in sel.iter_values() {
                    if let (Ok(ks), Ok(vs)) = (std::str::from_utf8(k), std::str::from_utf8(v)) {
                        ns.selected.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
            // Temporary bridge removed: native bbolt `dns_cache` is read via `load_dns_cache_bbolt()`.
        }

        // 3. Root-level shared FakeIP buckets (`fakeip_domain4` across all cache_ids).
        if let Some(dom4) = tree.get_bucket(b"fakeip_domain4") {
            for (k, v) in dom4.iter_values() {
                if v.len() == 4 {
                    if let Ok(domain) = std::str::from_utf8(k) {
                        let ip = std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3]);
                        ns.fakeip.insert(domain.to_string(), ip.to_string());
                    }
                }
            }
        }

        ns
    }

    pub fn set_mode(&self, mode: &str) -> Result<()> {
        let key = bbolt_clash_mode_key(&self.cache_id);
        self.mutate_tree_and_flush(|tree| {
            tree.ensure_bucket(b"clash_mode")
                .set_value(key, mode.as_bytes().to_vec());
        })
    }

    pub fn set_selected(&self, selector: &str, member: &str) -> Result<()> {
        let cid = self.cache_id.clone();
        self.mutate_tree_and_flush(|tree| {
            bbolt_ensure_container_bucket(tree, &cid)
                .ensure_bucket(b"selected")
                .set_value(selector.as_bytes().to_vec(), member.as_bytes().to_vec());
        })
    }

    pub(crate) fn load_fakeip_typed(&self) -> Option<crate::dns::FakeIpSnapshot> {
        self.with_tree(|tree| {
            let addr_b = tree.get_bucket(b"fakeip_address");
            let dom4_b = tree.get_bucket(b"fakeip_domain4");
            let dom6_b = tree.get_bucket(b"fakeip_domain6");
            if addr_b.is_none() && dom4_b.is_none() && dom6_b.is_none() {
                return None;
            }
            let mut snap = crate::dns::FakeIpSnapshot::default();
            if let Some(meta_raw) = addr_b.and_then(|b| b.get_value(b"fakeip_metadata")) {
                match crate::dns::FakeIpMetadata::decode(meta_raw) {
                    Ok(m) => snap.metadata = m,
                    Err(e) => tracing::warn!("cache_file: ignored invalid fakeip_metadata: {e}"),
                }
            }
            let mut seen_v4: std::collections::HashSet<String> = std::collections::HashSet::new();
            if let Some(b) = dom4_b {
                for (k, v) in b.iter_values() {
                    if v.len() == 4 {
                        if let Ok(dom) = std::str::from_utf8(k) {
                            let d = dom.trim_end_matches('.').to_ascii_lowercase();
                            if seen_v4.insert(d.clone()) {
                                snap.v4.push((d, std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3])));
                            }
                        }
                    }
                }
            }
            let mut seen_v6: std::collections::HashSet<String> = std::collections::HashSet::new();
            if let Some(b) = dom6_b {
                for (k, v) in b.iter_values() {
                    if v.len() == 16 {
                        if let Ok(dom) = std::str::from_utf8(k) {
                            let d = dom.trim_end_matches('.').to_ascii_lowercase();
                            if seen_v6.insert(d.clone()) {
                                let oct: [u8; 16] = v.try_into().unwrap();
                                snap.v6.push((d, std::net::Ipv6Addr::from(oct)));
                            }
                        }
                    }
                }
            }
            // Fallback: merge any raw IP->domain entries in `fakeip_address` not present in domain4/6.
            if let Some(b) = addr_b {
                for (k, v) in b.iter_values() {
                    if k == b"fakeip_metadata" {
                        continue;
                    }
                    let Ok(dom) = std::str::from_utf8(v) else {
                        continue;
                    };
                    let d = dom.trim_end_matches('.').to_ascii_lowercase();
                    if k.len() == 4 && seen_v4.insert(d.clone()) {
                        snap.v4.push((d, std::net::Ipv4Addr::new(k[0], k[1], k[2], k[3])));
                    } else if k.len() == 16 && seen_v6.insert(d.clone()) {
                        let oct: [u8; 16] = k.try_into().unwrap();
                        snap.v6.push((d, std::net::Ipv6Addr::from(oct)));
                    }
                }
            }
            Some(snap)
        })
    }

    pub(crate) fn save_fakeip_typed(&self, snap: &crate::dns::FakeIpSnapshot) -> Result<()> {
        let meta_bytes = snap.metadata.encode();
        self.mutate_tree_and_flush(|tree| {
            let addr_b = tree.ensure_bucket(b"fakeip_address");
            addr_b.entries.clear();
            addr_b.set_value(b"fakeip_metadata", meta_bytes);
            for (dom, ip) in &snap.v4 {
                let d = dom.trim_end_matches('.').to_ascii_lowercase();
                addr_b.set_value(ip.octets().to_vec(), d.into_bytes());
            }
            for (dom, ip) in &snap.v6 {
                let d = dom.trim_end_matches('.').to_ascii_lowercase();
                addr_b.set_value(ip.octets().to_vec(), d.into_bytes());
            }

            let dom4_b = tree.ensure_bucket(b"fakeip_domain4");
            dom4_b.entries.clear();
            for (dom, ip) in &snap.v4 {
                let d = dom.trim_end_matches('.').to_ascii_lowercase();
                dom4_b.set_value(d.into_bytes(), ip.octets().to_vec());
            }

            let dom6_b = tree.ensure_bucket(b"fakeip_domain6");
            dom6_b.entries.clear();
            for (dom, ip) in &snap.v6 {
                let d = dom.trim_end_matches('.').to_ascii_lowercase();
                dom6_b.set_value(d.into_bytes(), ip.octets().to_vec());
            }
        })
    }

    pub fn set_fakeip(&self, map: HashMap<String, String>) -> Result<()> {
        self.mutate_tree_and_flush(|tree| {
            // Preserve `fakeip_metadata` if already present; rewrite v4 mappings.
            let meta = tree
                .get_bucket(b"fakeip_address")
                .and_then(|b| b.get_value(b"fakeip_metadata"))
                .map(|b| b.to_vec());
            let mut old_v6_addrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            if let Some(addr_b) = tree.get_bucket(b"fakeip_address") {
                for (k, v) in addr_b.iter_values() {
                    if k.len() == 16 {
                        old_v6_addrs.push((k.to_vec(), v.to_vec()));
                    }
                }
            }
            let addr_b = tree.ensure_bucket(b"fakeip_address");
            addr_b.entries.clear();
            if let Some(m) = meta {
                addr_b.set_value(b"fakeip_metadata", m);
            }
            for (k, v) in old_v6_addrs {
                addr_b.set_value(k, v);
            }
            let mut v4_pairs: Vec<(String, [u8; 4])> = Vec::new();
            for (domain, ip_s) in &map {
                if let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() {
                    let dom = domain.trim_end_matches('.').to_ascii_lowercase();
                    v4_pairs.push((dom, ip.octets()));
                }
            }
            for (dom, octets) in &v4_pairs {
                tree.ensure_bucket(b"fakeip_address")
                    .set_value(octets.to_vec(), dom.as_bytes().to_vec());
            }
            let dom4 = tree.ensure_bucket(b"fakeip_domain4");
            dom4.entries.clear();
            for (dom, octets) in v4_pairs {
                dom4.set_value(dom.into_bytes(), octets.to_vec());
            }
        })
    }

    pub(crate) fn load_dns_cache_bbolt(&self) -> Vec<crate::dns::BboltDnsEntry> {
        self.with_tree(|tree| {
            let Some(container) = bbolt_container_bucket(tree, &self.cache_id) else {
                return Vec::new();
            };
            let Some(dns_root) = container.get_bucket(b"dns_cache") else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for (sub_name, sub_bucket) in dns_root.iter_buckets() {
                for (k, v) in sub_bucket.iter_values() {
                    if v.len() < 8 {
                        continue;
                    }
                    let exp = i64::from_be_bytes(v[..8].try_into().unwrap());
                    out.push(crate::dns::BboltDnsEntry {
                        subbucket: sub_name.to_vec(),
                        key: k.to_vec(),
                        expire_unix_secs: exp,
                        wire: v[8..].to_vec(),
                    });
                }
            }
            out
        })
    }

    pub(crate) fn load_rdrc_bbolt(&self) -> Vec<crate::dns::BboltRdrcEntry> {
        self.with_tree(|tree| {
            let Some(container) = bbolt_container_bucket(tree, &self.cache_id) else {
                return Vec::new();
            };
            let Some(rdrc_root) = container.get_bucket(b"rdrc2") else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for (tag_bytes, sub_bucket) in rdrc_root.iter_buckets() {
                let Ok(server_tag) = std::str::from_utf8(tag_bytes) else {
                    continue;
                };
                for (k, v) in sub_bucket.iter_values() {
                    if v.len() < 8 {
                        continue;
                    }
                    let exp = i64::from_be_bytes(v[..8].try_into().unwrap());
                    out.push(crate::dns::BboltRdrcEntry {
                        server_tag: server_tag.to_string(),
                        key: k.to_vec(),
                        expire_unix_secs: exp,
                    });
                }
            }
            out
        })
    }

    /// Atomically persist `dns_cache` and/or `rdrc2` in one bbolt flush to
    /// avoid double-write amplification when both `store_dns` and `store_rdrc` are enabled.
    pub(crate) fn save_dns_and_rdrc_bbolt(
        &self,
        dns_entries: Option<&[crate::dns::BboltDnsEntry]>,
        rdrc_entries: Option<&[crate::dns::BboltRdrcEntry]>,
    ) -> Result<()> {
        let cid = self.cache_id.clone();
        self.mutate_tree_and_flush(|tree| {
            let container = bbolt_ensure_container_bucket(tree, &cid);
            if let Some(entries) = dns_entries {
                let dns_root = container.ensure_bucket(b"dns_cache");
                dns_root.entries.clear();
                for e in entries {
                    let mut val = Vec::with_capacity(8 + e.wire.len());
                    val.extend_from_slice(&e.expire_unix_secs.to_be_bytes());
                    val.extend_from_slice(&e.wire);
                    dns_root
                        .ensure_bucket(e.subbucket.clone())
                        .set_value(e.key.clone(), val);
                }
            }
            if let Some(entries) = rdrc_entries {
                let rdrc_root = container.ensure_bucket(b"rdrc2");
                rdrc_root.entries.clear();
                for e in entries {
                    rdrc_root
                        .ensure_bucket(e.server_tag.as_bytes().to_vec())
                        .set_value(e.key.clone(), e.expire_unix_secs.to_be_bytes().to_vec());
                }
            }
        })
    }

    /// Atomic write: serialize the full bbolt v2 tree (preserving all unknown
    /// buckets and sibling `cache_id` namespaces) to a freshly created random
    /// sibling `<path>.tmp-<hex>` (`O_EXCL` + `O_NOFOLLOW` + `0600` on Unix),
    /// fsync, and atomically rename over `<path>`.
    pub fn flush(&self) -> Result<()> {
        if self.readonly {
            return Ok(());
        }
        let _flush_guard = self.flush_lock.lock().unwrap();
        let data = {
            let mut g = self.inner.lock().unwrap();
            let next_txid = g.last_txid.saturating_add(1).max(2);
            let encoded = BboltWriter::encode(&g.tree, g.pagesize, next_txid)?;
            g.last_txid = next_txid;
            encoded
        };
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let (tmp_path, file) = create_private_cache_tmp_file(&self.path)?;
        let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));
        {
            use std::io::Write;
            let mut f = file;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, &self.path)?;
        tmp_guard.disarm();
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(df) = std::fs::File::open(dir) {
                let _ = df.sync_all();
            }
        }
        Ok(())
    }
}

fn legacy_json_to_bbolt_tree(namespaces: &HashMap<String, CacheNamespace>) -> BboltTree {
    let mut root = BboltTree::new();
    for (id, ns) in namespaces {
        if let Some(mode) = &ns.mode {
            root.ensure_bucket(b"clash_mode")
                .set_value(bbolt_clash_mode_key(id), mode.as_bytes().to_vec());
        }
        if !ns.selected.is_empty() {
            let sel = bbolt_ensure_container_bucket(&mut root, id).ensure_bucket(b"selected");
            for (k, v) in &ns.selected {
                sel.set_value(k.as_bytes().to_vec(), v.as_bytes().to_vec());
            }
        }
        for (domain, ip_s) in &ns.fakeip {
            let dom = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip4) = ip_s.parse::<std::net::Ipv4Addr>() {
                root.ensure_bucket(b"fakeip_address")
                    .set_value(ip4.octets().to_vec(), dom.as_bytes().to_vec());
                root.ensure_bucket(b"fakeip_domain4")
                    .set_value(dom.into_bytes(), ip4.octets().to_vec());
            } else if let Ok(ip6) = ip_s.parse::<std::net::Ipv6Addr>() {
                root.ensure_bucket(b"fakeip_address")
                    .set_value(ip6.octets().to_vec(), dom.as_bytes().to_vec());
                root.ensure_bucket(b"fakeip_domain6")
                    .set_value(dom.into_bytes(), ip6.octets().to_vec());
            }
        }
        if let Some(dns_val) = &ns.dns {
            let entries = crate::dns::migrate_legacy_json_dns_to_bbolt(dns_val);
            if !entries.is_empty() {
                let dns_root =
                    bbolt_ensure_container_bucket(&mut root, id).ensure_bucket(b"dns_cache");
                for e in entries {
                    let mut val = Vec::with_capacity(8 + e.wire.len());
                    val.extend_from_slice(&e.expire_unix_secs.to_be_bytes());
                    val.extend_from_slice(&e.wire);
                    dns_root
                        .ensure_bucket(e.subbucket)
                        .set_value(e.key, val);
                }
            }
        }
    }
    root
}

fn parse_legacy_json_cache(raw: &[u8]) -> Result<HashMap<String, CacheNamespace>> {
    let v: Value = serde_json::from_slice(raw)?;
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("legacy cache JSON root must be an object"))?;
    let nss = obj
        .get("namespaces")
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow!("legacy cache JSON missing 'namespaces' object"))?;
    let mut out = HashMap::new();
    for (id, ns) in nss {
        let mut entry = CacheNamespace {
            mode: ns
                .get("mode")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string()),
            dns: ns.get("dns").filter(|x| !x.is_null()).cloned(),
            ..Default::default()
        };
        for (field, target) in [
            ("selected", &mut entry.selected),
            ("fakeip", &mut entry.fakeip),
        ] {
            if let Some(m) = ns.get(field).and_then(|x| x.as_object()) {
                for (k, val) in m {
                    if let Some(val) = val.as_str() {
                        target.insert(k.clone(), val.to_string());
                    }
                }
            }
        }
        out.insert(id.clone(), entry);
    }
    Ok(out)
}

pub const CLASH_API_KEYS: &[&str] = &[
    "external_controller",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "external_ui_http_client",
    "secret",
    "default_mode",
    "access_control_allow_origin",
    "access_control_allow_private_network",
    "store_mode",
    "store_selected",
    "store_fakeip",
    "cache_file",
    "cache_id",
];

#[derive(Clone, Debug)]
pub struct ClashApiConfig {
    pub external_controller: Option<String>,
    pub external_ui_download_url: Option<String>,
    pub secret: Option<String>,
    pub default_mode: String,
    pub allow_origin: Vec<String>,
    pub allow_private_network: bool,
}

fn is_non_default(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn normalize_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rule" => Some("rule"),
        "global" => Some("global"),
        "direct" => Some("direct"),
        _ => None,
    }
}

fn normalize_controller_addr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let normalized = if let Some(port_part) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port_part}")
    } else {
        trimmed.to_string()
    };
    if normalized.parse::<SocketAddr>().is_ok() {
        return Ok(normalized);
    }
    // Also permit host:port (e.g. localhost:9090) with a valid numeric u16 port.
    let (host, port_s) = normalized.rsplit_once(':').ok_or_else(|| {
        anyhow!("experimental.clash_api.external_controller: invalid address '{raw}'")
    })?;
    // Unbracketed IPv6 (`::1:9090`) leaves a bare-IPv6 host part
    // after the port split; only `[v6]:port` (SocketAddr above)
    // or domain/IPv4 `host:port` is a controller address.
    if !is_valid_bare_host(host) || host.contains(':') {
        return Err(anyhow!(
            "experimental.clash_api.external_controller: invalid host in '{raw}'"
        ));
    }
    let _port: u16 = port_s.parse().map_err(|_| {
        anyhow!("experimental.clash_api.external_controller: invalid port in '{raw}'")
    })?;
    Ok(normalized)
}

/// Strictly validate `experimental.clash_api` and parse its runtime configuration.
pub fn parse_and_validate(v: &Value) -> Result<ClashApiConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("experimental.clash_api must be a JSON object"))?;

    for (k, val) in obj {
        let ks = k.as_str();
        if !CLASH_API_KEYS.contains(&ks) {
            return Err(anyhow!("experimental.clash_api: unknown field '{k}'"));
        }
        // Declared-type check first: default-like wrong-typed values
        // (external_ui_download_url: false, store_mode: 0) must not
        // slip past the gates below as "unset".
        let ty = match ks {
            "access_control_allow_private_network"
            | "store_mode"
            | "store_selected"
            | "store_fakeip" => crate::validate::FieldType::Bool,
            "access_control_allow_origin" => crate::validate::FieldType::StrOrList,
            "external_ui_http_client" => crate::validate::FieldType::StrOrObject,
            _ => crate::validate::FieldType::Str,
        };
        crate::validate::check_field_type("experimental.clash_api", ks, val, ty)?;
        // external_ui static serving, UI auto-download via direct HTTP/HTTPS,
        // and cache persistence are wired; custom download detour / http_client
        // remain unimplemented (loud, not faked).
        if matches!(
            ks,
            "external_ui_download_detour" | "external_ui_http_client"
        ) && is_non_default(val)
        {
            return Err(anyhow!(
                "experimental.clash_api.{k} is not implemented in this kernel (UI auto-download uses direct built-in HTTP/HTTPS only)"
            ));
        }
    }

    let external_ui_download_url = match obj.get("external_ui_download_url") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => {
            crate::route::validate_http_url(s)
                .map_err(|e| anyhow!("experimental.clash_api.external_ui_download_url: {e}"))?;
            Some(s.clone())
        }
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.external_ui_download_url must be a string"
            ))
        }
    };

    let external_controller = match obj.get("external_controller") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(normalize_controller_addr(s)?),
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.external_controller must be a string"
            ))
        }
    };

    let secret = match obj.get("secret") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(anyhow!("experimental.clash_api.secret must be a string")),
    };

    let default_mode = match obj.get("default_mode") {
        None | Some(Value::Null) => "rule".to_string(),
        Some(Value::String(s)) if s.trim().is_empty() => "rule".to_string(),
        Some(Value::String(s)) => normalize_mode(s)
            .ok_or_else(|| {
                anyhow!(
                    "experimental.clash_api.default_mode: invalid mode '{s}' (expected rule|global|direct)"
                )
            })?
            .to_string(),
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.default_mode must be a string"
            ))
        }
    };

    let allow_origin = match obj.get("access_control_allow_origin") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s.clone()]
            }
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    anyhow!(
                        "experimental.clash_api.access_control_allow_origin entries must be strings"
                    )
                })?;
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            out
        }
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.access_control_allow_origin must be a string or array of strings"
            ))
        }
    };

    let allow_private_network = match obj.get("access_control_allow_private_network") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.access_control_allow_private_network must be a boolean"
            ))
        }
    };

    Ok(ClashApiConfig {
        external_controller,
        external_ui_download_url,
        secret,
        default_mode,
        allow_origin,
        allow_private_network,
    })
}

#[derive(Clone, Debug)]
struct ConfigSnapshot {
    port: u64,
    socks_port: u64,
    redir_port: u64,
    tproxy_port: u64,
    mixed_port: u64,
    allow_lan: bool,
    bind_address: String,
    log_level: String,
    ipv6: bool,
}

impl ConfigSnapshot {
    fn from_config(cfg: &Value) -> Result<Self> {
        if !cfg.is_object() {
            return Err(anyhow!("config must be a JSON object"));
        }
        let log_level = match cfg.get("log").filter(|v| !v.is_null()) {
            Some(log) => {
                crate::validate::validate_log(log)?;
                s_strict(log, "level", "log")?
                    .filter(|s| !s.is_empty())
                    .unwrap_or("info")
                    .to_string()
            }
            None => "info".to_string(),
        };
        let mut snap = Self {
            port: 0,
            socks_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "*".to_string(),
            log_level,
            ipv6: false,
        };
        for (idx, inb) in arr_strict(cfg, "inbounds", "config")?
            .into_iter()
            .enumerate()
        {
            let ctx = format!("inbounds[{idx}]");
            if !inb.is_object() {
                return Err(anyhow!("{ctx} must be a JSON object, got {inb}"));
            }
            let kind = s_strict(inb, "type", &ctx)?.unwrap_or("");
            if kind == "tun" {
                if inb.get("listen").is_some_and(|v| !v.is_null()) {
                    let _ = s_strict(inb, "listen", &ctx)?;
                    return Err(anyhow!("{ctx}: field 'listen' is not a tun field"));
                }
                if inb.get("listen_port").is_some_and(|v| !v.is_null()) {
                    let _ = u16_strict(inb, "listen_port", &ctx)?;
                    return Err(anyhow!("{ctx}: field 'listen_port' is not a tun field"));
                }
            }
            let lp = u16_strict(inb, "listen_port", &ctx)?.unwrap_or(0) as u64;
            match kind {
                "http" if snap.port == 0 => snap.port = lp,
                "socks" if snap.socks_port == 0 => snap.socks_port = lp,
                "redirect" if snap.redir_port == 0 => snap.redir_port = lp,
                "tproxy" if snap.tproxy_port == 0 => snap.tproxy_port = lp,
                "mixed" if snap.mixed_port == 0 => snap.mixed_port = lp,
                _ => {}
            }
            if s_strict(inb, "listen", &ctx)?.is_some_and(|x| !x.is_empty()) {
                let ip = parse_listen_ip(inb, &ctx, "0.0.0.0")?;
                if ip.is_unspecified() {
                    snap.allow_lan = true;
                }
                if ip.is_ipv6() {
                    snap.ipv6 = true;
                }
            }
        }
        Ok(snap)
    }
}

pub(crate) fn has_direct_outbound(reg: &Registry) -> bool {
    if reg.outbounds.contains_key("direct") {
        return true;
    }
    reg.order.iter().any(|tag| {
        reg.outbounds
            .get(tag)
            .is_some_and(|ob| ob.kind() == "direct")
    })
}

pub struct ClashApi {
    cfg: ClashApiConfig,
    /// Typed experimental config (cache_file/external_ui/store_*) from compat.
    compat: CompatClashConfig,
    store: Option<Arc<CacheStore>>,
    router: Option<Arc<Router>>,
    registry: Registry,
    mode: Arc<RwLock<String>>,
    snapshot: ConfigSnapshot,
    rules: Vec<Value>,
    final_outbound: String,
    rate_sampler: crate::traffic::RateSampler,
    ui_download_done: tokio::sync::watch::Sender<bool>,
    ui_inflight_reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl ClashApi {
    /// Build a `ClashApi` instance if `experimental.clash_api` (or
    /// `experimental.cache_file`) is present in `cfg`.
    /// Validates `clash_api`, `cache_file`, and all `inbounds`/`log`/`route`
    /// fields read by Clash API strictly even when constructed directly outside
    /// `Engine::new`.
    pub fn from_config(cfg: &Value, registry: Registry) -> Result<Option<Arc<Self>>> {
        let mode = Arc::new(RwLock::new("rule".to_string()));
        Self::from_config_with_mode(cfg, registry, mode)
    }

    /// Build a `ClashApi` instance sharing `mode` with `Router` so `PATCH /configs`
    /// mode updates immediately affect live routing decisions.
    pub fn from_config_with_mode(
        cfg: &Value,
        registry: Registry,
        mode: Arc<RwLock<String>>,
    ) -> Result<Option<Arc<Self>>> {
        Self::build(cfg, registry, mode, None, None, false)
    }

    /// Engine entry point: also wires the router (DNS query endpoint,
    /// FakeIP cache restore/persistence).
    pub fn from_config_with_router(
        cfg: &Value,
        registry: Registry,
        router: Arc<Router>,
    ) -> Result<Option<Arc<Self>>> {
        Self::from_config_with_router_and_store(cfg, registry, router, None, false)
    }

    /// Engine entry point with an optional pre-opened `CacheStore` (shared with
    /// `Router` for remote `rule_set` caching) and explicit read-only flag.
    pub(crate) fn from_config_with_router_and_store(
        cfg: &Value,
        registry: Registry,
        router: Arc<Router>,
        preopened_store: Option<Arc<CacheStore>>,
        readonly_cache: bool,
    ) -> Result<Option<Arc<Self>>> {
        let mode = router.clash_mode();
        Self::build(cfg, registry, mode, Some(router), preopened_store, readonly_cache)
    }

    pub fn acquire_cache_lock(&self) -> Result<()> {
        if let Some(store) = &self.store {
            store.acquire_process_lock()?;
        }
        Ok(())
    }

    fn build(
        cfg: &Value,
        registry: Registry,
        mode: Arc<RwLock<String>>,
        router: Option<Arc<Router>>,
        preopened_store: Option<Arc<CacheStore>>,
        readonly_cache: bool,
    ) -> Result<Option<Arc<Self>>> {
        if !cfg.is_object() {
            return Err(anyhow!("config must be a JSON object"));
        }
        // Typed experimental AST: clash_api + cache_file + legacy migration.
        // Present when either section exists (cache-only mode included).
        let Some(compat) = crate::compat::parse_experimental(cfg)? else {
            return Ok(None);
        };
        let parsed = match cfg
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .filter(|v| !v.is_null())
        {
            Some(raw) => parse_and_validate(raw)?,
            None => ClashApiConfig {
                external_controller: None,
                external_ui_download_url: None,
                secret: None,
                default_mode: "rule".to_string(),
                allow_origin: Vec::new(),
                allow_private_network: false,
            },
        };
        // Parse snapshot, rules, and route.final strictly before opening any
        // cache file or mutating shared `mode` so malformed config fails cleanly
        // without side effects.
        let snapshot = ConfigSnapshot::from_config(cfg)?;
        let (rules, final_outbound) = match cfg.get("route").filter(|v| !v.is_null()) {
            Some(route) => {
                if !route.is_object() {
                    return Err(anyhow!("route must be a JSON object, got {route}"));
                }
                let rules = build_rules_list(route)?;
                let final_outbound = s_strict(route, "final", "route")?.unwrap_or("").to_string();
                (rules, final_outbound)
            }
            None => (Vec::new(), String::new()),
        };
        let store = if compat.cache.enabled {
            match preopened_store {
                Some(s) => Some(s),
                None => Some(if readonly_cache {
                    CacheStore::open_readonly(&compat.cache.path, &compat.cache.cache_id)?
                } else {
                    CacheStore::open(&compat.cache.path, &compat.cache.cache_id)?
                }),
            }
        } else {
            None
        };
        // Restore persisted state (mode/selector/fakeip); mismatches warn,
        // never fatal and never silent.
        let mut initial_mode = parsed.default_mode.clone();
        if let Some(store) = &store {
            let ns = store.namespace();
            if compat.store_mode {
                if let Some(m) = ns.mode.as_deref().and_then(normalize_mode) {
                    initial_mode = m.to_string();
                } else if let Some(m) = &ns.mode {
                    tracing::warn!("cache_file: stored mode '{m}' invalid, using default");
                }
            }
            if compat.store_selected {
                for (sel, member) in &ns.selected {
                    let restored = registry
                        .outbounds
                        .get(sel)
                        .and_then(|ob| ob.group_select(member));
                    match restored {
                        Some(Ok(())) => {}
                        Some(Err(e)) => {
                            tracing::warn!("cache_file: restore selector {sel}={member}: {e}")
                        }
                        None => tracing::warn!(
                            "cache_file: restore selector {sel}={member}: not a selector"
                        ),
                    }
                }
            }
            if compat.cache.store_fakeip {
                if let Some(snap) = store.load_fakeip_typed() {
                    match &router {
                        Some(r) => {
                            let (restored, reset) = r.dns_client().restore_fakeip_typed(&snap);
                            if reset {
                                tracing::info!(
                                    "cache_file: fakeip CIDR range changed; reset persisted v4/v6 fakeip mappings"
                                );
                                if !readonly_cache {
                                    let fresh = r.dns_client().fakeip_snapshot_typed();
                                    if let Err(e) = store.save_fakeip_typed(&fresh) {
                                        tracing::warn!(
                                            "cache_file: persist reset fakeip metadata: {e}"
                                        );
                                    }
                                }
                            } else if restored == 0 && (!snap.v4.is_empty() || !snap.v6.is_empty())
                            {
                                tracing::warn!(
                                    "cache_file: stored fakeip mappings did not match any fakeip pool"
                                );
                            }
                        }
                        None => tracing::warn!(
                            "cache_file: store_fakeip set but no router wired; mappings not restored"
                        ),
                    }
                }
            }
            if compat.cache.store_dns {
                match &router {
                    Some(r) => {
                        let dns = r.dns_client();
                        let entries = store.load_dns_cache_bbolt();
                        if !entries.is_empty() {
                            let n = dns.restore_dns_cache_bbolt(&entries);
                            tracing::debug!("cache_file: restored {n} dns_cache bbolt entries");
                        }
                        dns.enable_cache_persistence();
                    }
                    None => tracing::warn!(
                        "cache_file: store_dns set but no router wired; dns cache not persisted"
                    ),
                }
            }
            if let Some(r) = &router {
                let dns = r.dns_client();
                dns.configure_rdrc(compat.cache.rdrc_timeout, compat.cache.store_rdrc);
                if compat.cache.store_rdrc {
                    let rdrc_entries = store.load_rdrc_bbolt();
                    if !rdrc_entries.is_empty() {
                        let n = dns.restore_rdrc_bbolt(&rdrc_entries);
                        tracing::debug!("cache_file: restored {n} rdrc2 bbolt entries");
                    }
                }
            } else if compat.cache.store_rdrc {
                tracing::warn!(
                    "cache_file: store_rdrc set but no router wired; rdrc not persisted"
                );
            }
        }
        *mode.write().unwrap() = initial_mode;
        let (ui_download_done, _) = tokio::sync::watch::channel(false);
        Ok(Some(Arc::new(Self {
            cfg: parsed,
            compat,
            store,
            router,
            registry,
            mode,
            snapshot,
            rules,
            final_outbound,
            rate_sampler: crate::traffic::RateSampler::new(),
            ui_download_done,
            ui_inflight_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })))
    }

    /// True when `serve()` has work: a controller listener and/or the
    /// periodic FakeIP cache saver.
    pub fn needs_serve(&self) -> bool {
        self.listen_addr().is_some()
            || (self.compat.cache.store_fakeip && self.store.is_some() && self.router.is_some())
            || ((self.compat.cache.store_dns || self.compat.cache.store_rdrc)
                && self.store.is_some()
                && self.router.is_some())
    }

    fn spawn_fakeip_saver(self: &Arc<Self>) {
        if !(self.compat.cache.store_fakeip && self.store.is_some() && self.router.is_some()) {
            return;
        }
        let store = self.store.clone().unwrap();
        let router = self.router.clone().unwrap();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                let snap = router.dns_client().fakeip_snapshot_typed();
                if !snap.v4.is_empty() || !snap.v6.is_empty() {
                    let _ = store.save_fakeip_typed(&snap);
                }
            }
        });
    }

    fn spawn_dns_saver(self: &Arc<Self>) {
        let save_dns = self.compat.cache.store_dns;
        let save_rdrc = self.compat.cache.store_rdrc;
        if !((save_dns || save_rdrc) && self.store.is_some() && self.router.is_some()) {
            return;
        }
        let store = self.store.clone().unwrap();
        let dns = self.router.clone().unwrap().dns_client();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(30),
                Duration::from_secs(30),
            );
            let mut cleanup_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(3600),
                Duration::from_secs(3600),
            );
            let mut last_generation = dns.dns_cache_generation();
            loop {
                tokio::select! {
                    _ = dns.wait_dns_cache_generation(last_generation) => {
                        // Coalesce bursts into one write and absorb all changes
                        // that arrive during the debounce window.
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        last_generation = dns.dns_cache_generation();
                    }
                    _ = tick.tick() => {
                        last_generation = dns.dns_cache_generation();
                    }
                    _ = cleanup_tick.tick() => {
                        let _ = dns.cleanup_expired_rdrc();
                        last_generation = dns.dns_cache_generation();
                    }
                }
                let dns_snap = save_dns.then(|| dns.dns_cache_snapshot_bbolt());
                let rdrc_snap = save_rdrc.then(|| dns.rdrc_snapshot_bbolt());
                if let Err(e) =
                    store.save_dns_and_rdrc_bbolt(dns_snap.as_deref(), rdrc_snap.as_deref())
                {
                    tracing::warn!("cache_file: persist dns/rdrc cache: {e}");
                }
            }
        });
    }

    /// Write pending persisted cache state immediately (used on graceful shutdown).
    pub fn flush_persisted_cache(&self) {
        let (Some(store), Some(router)) = (&self.store, &self.router) else {
            return;
        };
        if self.compat.cache.store_fakeip && router.dns_client().has_fakeip_server() {
            let snap = router.dns_client().fakeip_snapshot_typed();
            if !snap.v4.is_empty() || !snap.v6.is_empty() {
                if let Err(e) = store.save_fakeip_typed(&snap) {
                    tracing::warn!("cache_file: flush fakeip cache: {e}");
                }
            }
        }
        let dns_snap = if self.compat.cache.store_dns {
            let v = router.dns_client().dns_cache_snapshot_bbolt();
            (!v.is_empty()).then_some(v)
        } else {
            None
        };
        let rdrc_snap = if self.compat.cache.store_rdrc {
            let v = router.dns_client().rdrc_snapshot_bbolt();
            (!v.is_empty()).then_some(v)
        } else {
            None
        };
        if dns_snap.is_some() || rdrc_snap.is_some() {
            if let Err(e) = store.save_dns_and_rdrc_bbolt(dns_snap.as_deref(), rdrc_snap.as_deref())
            {
                tracing::warn!("cache_file: flush dns/rdrc cache: {e}");
            }
        }
    }

    /// Download and extract `external_ui` if configured and missing or empty.
    /// Returns `Ok(true)` if downloaded and extracted, `Ok(false)` if skipped.
    pub async fn ensure_external_ui(&self) -> Result<bool> {
        if self.compat.external_ui.is_empty() {
            return Ok(false);
        }
        let target = PathBuf::from(&self.compat.external_ui);
        let url = if self.compat.external_ui_download_url.is_empty() {
            DEFAULT_EXTERNAL_UI_DOWNLOAD_URL.to_string()
        } else {
            self.compat.external_ui_download_url.clone()
        };
        tokio::task::spawn_blocking(move || download_and_extract_external_ui(&target, &url))
            .await
            .map_err(|e| anyhow!("external_ui download task panicked: {e}"))?
    }

    fn spawn_ui_downloader(self: &Arc<Self>) {
        if self.compat.external_ui.is_empty() {
            let _ = self.ui_download_done.send(true);
            return;
        }
        let api = self.clone();
        tokio::spawn(async move {
            if let Err(e) = api.ensure_external_ui().await {
                tracing::error!("clash_api: external_ui download failed (continuing startup): {e}");
            }
            let _ = api.ui_download_done.send(true);
        });
    }

    #[cfg(test)]
    async fn wait_external_ui_ready(&self) {
        let mut rx = self.ui_download_done.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|done| *done).await;
    }

    pub fn listen_addr(&self) -> Option<&str> {
        self.cfg.external_controller.as_deref()
    }

    pub fn mode(&self) -> String {
        self.mode.read().unwrap().clone()
    }

    /// Bind the configured `external_controller` address and serve HTTP/1.1 requests.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        self.spawn_fakeip_saver();
        self.spawn_dns_saver();
        let Some(addr) = self.cfg.external_controller.as_deref() else {
            // Cache-only mode: keep the saver alive, nothing to listen on.
            std::future::pending::<()>().await;
            return Ok(());
        };
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| anyhow!("clash_api: bind '{addr}': {e}"))?;
        let local = listener.local_addr()?;
        tracing::info!("clash_api listening on {local}");
        self.spawn_ui_downloader();
        self.serve_listener(listener).await
    }

    /// Bind `external_controller` and spawn the accept loop on Tokio, returning
    /// the bound local `SocketAddr` (useful with port `0` in tests) and task handle.
    pub async fn spawn(self: Arc<Self>) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
        self.spawn_fakeip_saver();
        self.spawn_dns_saver();
        let addr = self
            .cfg
            .external_controller
            .as_deref()
            .ok_or_else(|| anyhow!("clash_api: external_controller not configured"))?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| anyhow!("clash_api: bind '{addr}': {e}"))?;
        let local = listener.local_addr()?;
        self.spawn_ui_downloader();
        let handle = tokio::spawn(async move { self.serve_listener(listener).await });
        Ok((local, handle))
    }

    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _peer) = listener.accept().await?;
            let api = self.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, api).await {
                    tracing::debug!("clash_api connection error: {e}");
                }
            });
        }
    }

    fn cors_headers(&self, req_origin: Option<&str>, is_preflight: bool) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if !self.cfg.allow_origin.is_empty() {
            if self.cfg.allow_origin.iter().any(|o| o == "*") {
                headers.push(("Access-Control-Allow-Origin".to_string(), "*".to_string()));
            } else if let Some(origin) = req_origin {
                if self.cfg.allow_origin.iter().any(|o| o == origin) {
                    headers.push((
                        "Access-Control-Allow-Origin".to_string(),
                        origin.to_string(),
                    ));
                    headers.push(("Vary".to_string(), "Origin".to_string()));
                }
            } else if self.cfg.allow_origin.len() == 1 {
                headers.push((
                    "Access-Control-Allow-Origin".to_string(),
                    self.cfg.allow_origin[0].clone(),
                ));
            }
        }
        if self.cfg.allow_private_network {
            headers.push((
                "Access-Control-Allow-Private-Network".to_string(),
                "true".to_string(),
            ));
        }
        if is_preflight {
            headers.push((
                "Access-Control-Allow-Methods".to_string(),
                "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string(),
            ));
            headers.push((
                "Access-Control-Allow-Headers".to_string(),
                "Content-Type, Authorization".to_string(),
            ));
            headers.push(("Access-Control-Max-Age".to_string(), "86400".to_string()));
        }
        headers
    }

    fn check_auth(&self, headers: &HashMap<String, String>) -> bool {
        let Some(expected) = self.cfg.secret.as_deref() else {
            return true;
        };
        let Some(auth) = headers.get("authorization") else {
            return false;
        };
        auth.strip_prefix("Bearer ") == Some(expected)
    }

    /// Auth for WebSocket upgrades: accepts `Authorization: Bearer <secret>`
    /// or `?token=<secret>` query fallback (browsers cannot set custom headers
    /// on WebSocket handshakes; mihomo behaviour). Open when no secret is set.
    fn check_ws_auth(&self, req: &HttpRequest) -> bool {
        let Some(expected) = self.cfg.secret.as_deref() else {
            return true;
        };
        if self.check_auth(&req.headers) {
            return true;
        }
        let query = parse_query_string(&req.target);
        query.get("token").map(|s| s.as_str()) == Some(expected)
    }

    fn dispatch(&self, req: &HttpRequest) -> HttpResponse {
        let origin = req.headers.get("origin").map(|s| s.as_str());

        if req.method == "OPTIONS" {
            let mut resp = HttpResponse::no_content();
            resp.extra_headers = self.cors_headers(origin, true);
            return resp;
        }

        let cors = self.cors_headers(origin, false);

        // Static UI is served without auth (mihomo behaviour); API is not.
        let ui_path = req.target.split('?').next().unwrap_or(&req.target);
        if ui_path == "/ui" || ui_path.starts_with("/ui/") {
            let mut resp = if req.method == "GET" {
                self.serve_ui(ui_path)
            } else {
                HttpResponse::method_not_allowed()
            };
            resp.extra_headers.extend(cors);
            return resp;
        }

        if !self.check_auth(&req.headers) {
            let mut resp =
                HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
            resp.extra_headers = cors;
            resp.extra_headers
                .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
            return resp;
        }

        let path = req.target.split('?').next().unwrap_or(&req.target);
        let mut resp = match path {
            "/" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"hello": "sing-box"})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/version" => match req.method.as_str() {
                "GET" => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "premium": true,
                        "meta": true
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            "/configs" => match req.method.as_str() {
                "GET" => self.handle_get_configs(),
                "PATCH" => self.handle_patch_configs(&req.body),
                // API-01: reload is not implemented; never fake 204.
                "PUT" => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "config reload (PUT /configs) is not implemented in this kernel"
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            "/proxies" => match req.method.as_str() {
                "GET" => self.handle_get_proxies(),
                _ => HttpResponse::method_not_allowed(),
            },
            "/group" => match req.method.as_str() {
                "GET" => self.handle_get_groups(),
                _ => HttpResponse::method_not_allowed(),
            },
            "/providers/proxies" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"providers": {}})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/providers/rules" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"providers": []})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/rules" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"rules": self.rules})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/connections" => match req.method.as_str() {
                "GET" if is_ws_upgrade_attempt(req) => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "WebSocket streaming for /connections requires the async server path"
                    }),
                ),
                "GET" => HttpResponse::json(200, "OK", &connections_snapshot_json()),
                "DELETE" => {
                    let _ = crate::traffic::close_all();
                    HttpResponse::no_content()
                }
                _ => HttpResponse::method_not_allowed(),
            },
            "/traffic" => match req.method.as_str() {
                "GET" if is_ws_upgrade_attempt(req) => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "WebSocket streaming for /traffic requires the async server path"
                    }),
                ),
                "GET" => {
                    let (up, down) = self.rate_sampler.sample();
                    HttpResponse::json(200, "OK", &json!({ "up": up, "down": down }))
                }
                _ => HttpResponse::method_not_allowed(),
            },
            "/logs" | "/memory" => match req.method.as_str() {
                "GET" => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": format!(
                            "endpoint {path} requires WebSocket streaming which is not implemented in this kernel"
                        )
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            _ => {
                if let Some(rest) = path.strip_prefix("/group/") {
                    // Delay is probed asynchronously in handle_connection;
                    // sync dispatch only validates name/method here.
                    if let Some(encoded) = rest.strip_suffix("/delay") {
                        if encoded.is_empty() || encoded.contains('/') {
                            HttpResponse::not_found("not found")
                        } else if req.method != "GET" {
                            HttpResponse::method_not_allowed()
                        } else {
                            match percent_decode(encoded) {
                                Err(e) => HttpResponse::bad_request(&format!(
                                    "invalid group name encoding: {e}"
                                )),
                                Ok(name) if !self.registry.outbounds.contains_key(&name) => {
                                    HttpResponse::not_found(&format!("group not found: {name}"))
                                }
                                Ok(_) => HttpResponse::json(
                                    501,
                                    "Not Implemented",
                                    &json!({
                                        "message": "delay probe requires the async server path"
                                    }),
                                ),
                            }
                        }
                    } else {
                        self.handle_proxy_subroute(&req.method, rest, &req.body)
                    }
                } else if let Some(rest) = path.strip_prefix("/connections/") {
                    if !rest.is_empty() && !rest.contains('/') {
                        match percent_decode(rest) {
                            Err(e) => HttpResponse::bad_request(&format!(
                                "invalid connection id encoding: {e}"
                            )),
                            Ok(id) => match req.method.as_str() {
                                "GET" => match crate::traffic::get(&id) {
                                    Some(c) => HttpResponse::json(200, "OK", &connection_json(&c)),
                                    None => HttpResponse::not_found(&format!(
                                        "connection not found: {id}"
                                    )),
                                },
                                "DELETE" => {
                                    if crate::traffic::close(&id) {
                                        HttpResponse::no_content()
                                    } else {
                                        HttpResponse::not_found(&format!(
                                            "connection not found: {id}"
                                        ))
                                    }
                                }
                                _ => HttpResponse::method_not_allowed(),
                            },
                        }
                    } else {
                        HttpResponse::not_found("not found")
                    }
                } else if let Some(rest) = path.strip_prefix("/proxies/") {
                    self.handle_proxy_subroute(&req.method, rest, &req.body)
                } else {
                    HttpResponse::not_found("not found")
                }
            }
        };

        resp.extra_headers.extend(cors);
        resp
    }

    fn handle_get_configs(&self) -> HttpResponse {
        let mode = self.mode.read().unwrap().clone();
        HttpResponse::json(
            200,
            "OK",
            &json!({
                "port": self.snapshot.port,
                "socks-port": self.snapshot.socks_port,
                "redir-port": self.snapshot.redir_port,
                "tproxy-port": self.snapshot.tproxy_port,
                "mixed-port": self.snapshot.mixed_port,
                "allow-lan": self.snapshot.allow_lan,
                "bind-address": self.snapshot.bind_address,
                "mode": mode,
                "mode-list": ["rule", "global", "direct"],
                "log-level": self.snapshot.log_level,
                "ipv6": self.snapshot.ipv6
            }),
        )
    }

    fn handle_patch_configs(&self, body: &[u8]) -> HttpResponse {
        let parsed: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid JSON body: {e}"));
            }
        };
        let Some(obj) = parsed.as_object() else {
            return HttpResponse::bad_request("request body must be a JSON object");
        };
        // Only `mode` is live-updatable; any other field must not be
        // silently ignored behind a 204 (API-01 class).
        let unsupported: Vec<&str> = obj
            .keys()
            .map(|k| k.as_str())
            .filter(|k| *k != "mode")
            .collect();
        if !unsupported.is_empty() {
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({
                    "message": format!(
                        "PATCH /configs fields not implemented in this kernel: {}",
                        unsupported.join(", ")
                    )
                }),
            );
        }
        if let Some(mode_val) = obj.get("mode") {
            let Some(mode_str) = mode_val.as_str() else {
                return HttpResponse::bad_request("mode must be a string (rule|global|direct)");
            };
            let Some(norm) = normalize_mode(mode_str) else {
                return HttpResponse::bad_request(&format!(
                    "invalid mode '{mode_str}' (expected rule|global|direct)"
                ));
            };
            if norm == "direct" && !has_direct_outbound(&self.registry) {
                return HttpResponse::bad_request(
                    "cannot switch to direct mode: no direct outbound configured",
                );
            }
            *self.mode.write().unwrap() = norm.to_string();
            if self.compat.store_mode {
                if let Some(store) = &self.store {
                    if let Err(e) = store.set_mode(norm) {
                        tracing::warn!("cache_file: persist mode: {e}");
                    }
                }
            }
        }
        HttpResponse::no_content()
    }

    fn proxy_object(&self, tag: &str) -> Option<Value> {
        let ob = self.registry.outbounds.get(tag)?;
        let mut obj = Map::new();
        obj.insert("name".to_string(), json!(ob.tag()));
        obj.insert("type".to_string(), json!(clash_proxy_type(ob.kind())));
        if let Some(all) = ob.group_all() {
            obj.insert("all".to_string(), json!(all));
        }
        if let Some(now) = ob.group_now() {
            obj.insert("now".to_string(), json!(now));
        }
        obj.insert("history".to_string(), json!([]));
        Some(Value::Object(obj))
    }

    fn handle_get_proxies(&self) -> HttpResponse {
        let mut map = Map::new();
        for tag in &self.registry.order {
            if let Some(obj) = self.proxy_object(tag) {
                map.insert(tag.clone(), obj);
            }
        }
        // GLOBAL mirrors upstream dashboards: Fallback over the groups,
        // now = route final when it is a group. Never overwrites a real
        // outbound literally tagged GLOBAL.
        if !map.contains_key("GLOBAL") {
            let groups: Vec<String> = self
                .registry
                .order
                .iter()
                .filter(|tag| {
                    self.registry
                        .outbounds
                        .get(*tag)
                        .is_some_and(|ob| matches!(ob.kind(), "selector" | "urltest"))
                })
                .cloned()
                .collect();
            if !groups.is_empty() {
                let now = if groups.contains(&self.final_outbound) {
                    self.final_outbound.clone()
                } else {
                    groups[0].clone()
                };
                map.insert(
                    "GLOBAL".to_string(),
                    json!({"all": groups, "history": [], "name": "GLOBAL", "now": now,
                           "type": "Fallback", "udp": true}),
                );
            }
        }
        HttpResponse::json(200, "OK", &json!({ "proxies": Value::Object(map) }))
    }

    fn handle_get_groups(&self) -> HttpResponse {
        let groups: Vec<Value> = self
            .registry
            .order
            .iter()
            .filter(|tag| {
                self.registry
                    .outbounds
                    .get(*tag)
                    .is_some_and(|ob| matches!(ob.kind(), "selector" | "urltest"))
            })
            .filter_map(|tag| self.proxy_object(tag))
            .collect();
        HttpResponse::json(200, "OK", &json!({ "proxies": groups }))
    }

    fn serve_ui(&self, path: &str) -> HttpResponse {
        self.serve_ui_with_limits(path, MAX_UI_SINGLE_FILE_BYTES, MAX_UI_CONCURRENT_READS)
    }

    fn serve_ui_with_limits(
        &self,
        path: &str,
        max_file_bytes: usize,
        max_concurrent_reads: usize,
    ) -> HttpResponse {
        if self.compat.external_ui.is_empty() {
            return HttpResponse::not_found("external_ui not configured");
        }
        let rel = path
            .strip_prefix("/ui")
            .unwrap_or("")
            .trim_start_matches('/');
        let rel = match percent_decode(rel) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(&format!("invalid ui path: {e}")),
        };
        let rel = if rel.is_empty() {
            "index.html".to_string()
        } else {
            rel
        };
        let root = Path::new(&self.compat.external_ui);
        let file = root.join(&rel);
        // Path traversal guard: canonical target must stay under root.
        let (Ok(root_c), Ok(file_c)) = (root.canonicalize(), file.canonicalize()) else {
            return HttpResponse::not_found("not found");
        };
        if !file_c.starts_with(&root_c) || !file_c.is_file() {
            return HttpResponse::not_found("not found");
        }
        let Some(permit) = UiReadPermit::try_acquire(&self.ui_inflight_reads, max_concurrent_reads)
        else {
            return HttpResponse::json(
                503,
                "Service Unavailable",
                &json!({ "message": "too many concurrent external_ui file reads" }),
            );
        };
        #[cfg(unix)]
        let opened = match open_verified_ui_file(&root_c, &file_c) {
            Ok(f) => f,
            Err(_) => return HttpResponse::not_found("not found"),
        };
        #[cfg(not(unix))]
        let opened = match std::fs::File::open(&file_c) {
            Ok(f) => f,
            Err(e) => return HttpResponse::bad_request(&format!("external_ui read: {e}")),
        };
        let body = match read_ui_file_bounded(opened, max_file_bytes) {
            Ok(b) => b,
            Err(UiReadError::TooLarge { max_bytes }) => {
                return HttpResponse::json(
                    413,
                    "Payload Too Large",
                    &json!({
                        "message": format!(
                            "external_ui file exceeds maximum allowed size ({max_bytes} bytes)"
                        )
                    }),
                );
            }
            Err(UiReadError::Io(e)) => {
                return HttpResponse::bad_request(&format!("external_ui read: {e}"));
            }
        };
        let ctype: &'static str = match file_c.extension().and_then(|e| e.to_str()).unwrap_or("") {
            "html" => "text/html; charset=utf-8",
            "js" => "application/javascript",
            "css" => "text/css",
            "json" => "application/json",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "ico" => "image/x-icon",
            _ => "application/octet-stream",
        };
        HttpResponse {
            status: 200,
            reason: "OK",
            body: Some(body),
            content_type: Some(ctype),
            extra_headers: Vec::new(),
            _ui_read_permit: Some(permit),
        }
    }

    /// Async endpoints (real delay probe, DNS query). Returns None for
    /// paths handled by sync dispatch. Auth/CORS mirror dispatch.
    async fn dispatch_async(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let path = req.target.split('?').next().unwrap_or(&req.target);
        let is_delay = (path.starts_with("/proxies/") || path.starts_with("/group/"))
            && path.ends_with("/delay");
        if !is_delay && path != "/dns/query" {
            return None;
        }
        let origin = req.headers.get("origin").map(|s| s.as_str());
        let cors = self.cors_headers(origin, false);
        let mut resp = if req.method == "OPTIONS" {
            let mut r = HttpResponse::no_content();
            r.extra_headers = self.cors_headers(origin, true);
            return Some(r);
        } else if !self.check_auth(&req.headers) {
            let mut r =
                HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
            r.extra_headers
                .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
            r
        } else if path == "/dns/query" {
            if req.method != "GET" {
                HttpResponse::method_not_allowed()
            } else {
                self.handle_dns_query(req).await
            }
        } else {
            self.handle_delay(req, path).await
        };
        resp.extra_headers.extend(cors);
        Some(resp)
    }

    async fn handle_delay(&self, req: &HttpRequest, path: &str) -> HttpResponse {
        if req.method != "GET" {
            return HttpResponse::method_not_allowed();
        }
        let rest = path
            .strip_prefix("/proxies/")
            .or_else(|| path.strip_prefix("/group/"))
            .unwrap_or("");
        let Some(encoded) = rest.strip_suffix("/delay") else {
            return HttpResponse::not_found("not found");
        };
        if encoded.is_empty() || encoded.contains('/') {
            return HttpResponse::not_found("not found");
        }
        let name = match percent_decode(encoded) {
            Ok(n) => n,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
            }
        };
        let Some(ob) = self.registry.outbounds.get(&name).cloned() else {
            return HttpResponse::not_found(&format!("proxy not found: {name}"));
        };
        let query = parse_query_string(&req.target);
        let url = query
            .get("url")
            .cloned()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms: u64 = query
            .get("timeout")
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000)
            .clamp(1, 60_000);
        match probe_http_delay(&ob, &url, timeout_ms).await {
            Ok(ms) => HttpResponse::json(200, "OK", &json!({ "delay": ms })),
            Err(e) => HttpResponse::json(
                400,
                "Bad Request",
                &json!({ "message": format!("delay probe failed: {e}") }),
            ),
        }
    }

    async fn handle_dns_query(&self, req: &HttpRequest) -> HttpResponse {
        let Some(router) = &self.router else {
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({"message": "dns query endpoint requires router wiring"}),
            );
        };
        let query = parse_query_string(&req.target);
        let name = query.get("name").cloned().unwrap_or_default();
        if name.is_empty() {
            return HttpResponse::bad_request("missing name");
        }
        let qtype = match query.get("type").map(|v| v.to_ascii_uppercase()).as_deref() {
            Some("AAAA") => 28,
            Some("CNAME") => 5,
            Some("TXT") => 16,
            Some("MX") => 15,
            _ => 1,
        };
        let wire = match crate::dns::build_query_pub(0, &name, qtype) {
            Ok(q) => q,
            Err(e) => return HttpResponse::bad_request(&e.to_string()),
        };
        match router.dns_client().exchange(&wire).await {
            Ok(resp) => {
                let answers = crate::dns::parse_answers_pub(&resp);
                HttpResponse::json(
                    200,
                    "OK",
                    &json!({"Status": 0, "TC": false, "RD": true, "RA": true, "AD": false,
                            "CD": false, "Question": [{"name": name, "type": qtype}],
                            "Answer": answers}),
                )
            }
            Err(e) => HttpResponse::bad_request(&e.to_string()),
        }
    }

    fn handle_proxy_subroute(&self, method: &str, rest: &str, body: &[u8]) -> HttpResponse {
        if let Some(encoded_name) = rest.strip_suffix("/delay") {
            if encoded_name.is_empty() || encoded_name.contains('/') {
                return HttpResponse::not_found("not found");
            }
            if method != "GET" {
                return HttpResponse::method_not_allowed();
            }
            let name = match percent_decode(encoded_name) {
                Ok(n) => n,
                Err(e) => {
                    return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
                }
            };
            if !self.registry.outbounds.contains_key(&name) {
                return HttpResponse::not_found(&format!("proxy not found: {name}"));
            }
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({
                    "message": "delay probe requires the async server path"
                }),
            );
        }

        if rest.is_empty() || rest.contains('/') {
            return HttpResponse::not_found("not found");
        }

        let name = match percent_decode(rest) {
            Ok(n) => n,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
            }
        };

        match method {
            "GET" => match self.proxy_object(&name) {
                Some(obj) => HttpResponse::json(200, "OK", &obj),
                None => HttpResponse::not_found(&format!("proxy not found: {name}")),
            },
            "PUT" => {
                let Some(ob) = self.registry.outbounds.get(&name) else {
                    return HttpResponse::not_found(&format!("proxy not found: {name}"));
                };
                let parsed: Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::bad_request(&format!("invalid JSON body: {e}"));
                    }
                };
                let Some(target) = parsed.get("name").and_then(|v| v.as_str()) else {
                    return HttpResponse::bad_request("missing string field 'name' in body");
                };
                match ob.group_select(target) {
                    None => HttpResponse::bad_request(&format!(
                        "proxy '{name}' (type '{}') does not support manual selection",
                        ob.kind()
                    )),
                    Some(Ok(())) => {
                        if self.compat.store_selected {
                            if let Some(store) = &self.store {
                                if let Err(e) = store.set_selected(&name, target) {
                                    tracing::warn!("cache_file: persist selector: {e}");
                                }
                            }
                        }
                        HttpResponse::no_content()
                    }
                    Some(Err(e)) => HttpResponse::bad_request(&e.to_string()),
                }
            }
            _ => HttpResponse::method_not_allowed(),
        }
    }
}

fn parse_query_string(target: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some((_, q)) = target.split_once('?') {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = |s: &str| {
                    percent_decode(&s.replace('+', " ")).unwrap_or_else(|_| s.to_string())
                };
                out.insert(dec(k), dec(v));
            }
        }
    }
    out
}

/// Real HTTP delay probe: dial through the outbound, wrap TLS for
/// https, send an HTTP/1.1 GET and read the status line. A TCP-only
/// connect time is never reported as HTTP delay (API-02).
async fn probe_http_delay(
    ob: &crate::core::OutboundRef,
    url: &str,
    timeout_ms: u64,
) -> Result<u64> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(anyhow!("delay url must be http:// or https://: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains(['\r', '\n', ' ']) {
        return Err(anyhow!("invalid delay url {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse::<u16>().unwrap(),
        ),
        _ => (
            authority.trim_matches(['[', ']']).to_string(),
            if is_https { 443 } else { 80 },
        ),
    };
    let probe = async {
        let start = std::time::Instant::now();
        let dest = Addr::Domain(host.clone(), port);
        let stream = crate::core::dial_tcp_timed(ob, &dest).await?;
        let mut stream = if is_https {
            let tls_cfg = json!({"enabled": true, "server_name": host});
            crate::tls_util::tls_client(stream, &tls_cfg, &host).await?
        } else {
            stream
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: singbox-rust-clash-delay\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            if buf.windows(2).any(|w| w == b"\r\n") || buf.len() > 8192 {
                break;
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let head = String::from_utf8_lossy(&buf);
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.starts_with("HTTP/") {
            return Err(anyhow!("delay probe: non-HTTP response '{status_line}'"));
        }
        Ok(start.elapsed().as_millis() as u64)
    };
    tokio::time::timeout(Duration::from_millis(timeout_ms), probe)
        .await
        .map_err(|_| anyhow!("delay probe timeout after {timeout_ms}ms"))?
}

fn clash_proxy_type(kind: &str) -> &str {
    match kind {
        "direct" => "Direct",
        "block" => "Reject",
        "dns" => "DNS",
        "selector" => "Selector",
        "urltest" => "URLTest",
        "socks" => "Socks5",
        "http" => "Http",
        "shadowsocks" => "Shadowsocks",
        "shadowtls" => "ShadowTLS",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria" => "Hysteria",
        "hysteria2" => "Hysteria2",
        "tuic" => "TUIC",
        "wireguard" => "WireGuard",
        other => other,
    }
}

fn build_rules_list(route: &Value) -> Result<Vec<Value>> {
    let rules_arr = arr_strict(route, "rules", "route")?;
    const MATCHER_KEYS: &[&str] = &[
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
        "ip_is_private",
        "source_ip_cidr",
        "source_ip_is_private",
        "port",
        "port_range",
        "source_port",
        "source_port_range",
        "inbound",
        "protocol",
        "network",
        "query_type",
        "process_name",
        "process_path",
        "process_path_regex",
        "rule_set",
        "clash_mode",
    ];
    let mut out = Vec::with_capacity(rules_arr.len());
    for (idx, r) in rules_arr.into_iter().enumerate() {
        let rctx = format!("route.rules[{idx}]");
        let obj = r
            .as_object()
            .ok_or_else(|| anyhow!("{rctx} must be a JSON object, got {r}"))?;
        let outbound = s_strict(r, "outbound", &rctx)?;
        let action = s_strict(r, "action", &rctx)?;
        let proxy = outbound.or(action).unwrap_or("").to_string();

        let rule_kind = s_strict(r, "type", &rctx)?;
        let (rule_type, payload) = if rule_kind == Some("logical") {
            let mode = s_strict(r, "mode", &rctx)?.unwrap_or("and");
            ("Logical".to_string(), format!("mode={mode}"))
        } else {
            let mut matched: Vec<(&str, String)> = Vec::new();
            for &k in MATCHER_KEYS {
                if let Some(v) = obj.get(k) {
                    matched.push((k, format_rule_value(v)));
                }
            }
            match matched.len() {
                0 => ("Match".to_string(), String::new()),
                1 => (matched[0].0.to_string(), matched[0].1.clone()),
                _ => (
                    "Rule".to_string(),
                    matched
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            }
        };

        out.push(json!({
            "type": rule_type,
            "payload": payload,
            "proxy": proxy
        }));
    }
    Ok(out)
}

fn format_rule_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(format_rule_value)
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(anyhow!("truncated percent escape"));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| anyhow!("invalid utf-8 in percent escape"))?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| anyhow!("invalid hex escape '%{hex_str}'"))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| anyhow!("invalid utf-8 after percent decode: {e}"))
}

// ============================================================================
// Hand-rolled HTTP/1.1 parser & writer
// ============================================================================

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Option<Vec<u8>>,
    content_type: Option<&'static str>,
    extra_headers: Vec<(String, String)>,
    /// Keeps `/ui/*` concurrency permit alive while the response body remains
    /// resident in memory until `write_http_response` completes.
    _ui_read_permit: Option<UiReadPermit>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Self {
            status,
            reason,
            body: Some(serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec())),
            content_type: Some("application/json; charset=utf-8"),
            extra_headers: Vec::new(),
            _ui_read_permit: None,
        }
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            body: None,
            content_type: None,
            extra_headers: Vec::new(),
            _ui_read_permit: None,
        }
    }

    fn bad_request(msg: &str) -> Self {
        Self::json(400, "Bad Request", &json!({ "message": msg }))
    }

    fn not_found(msg: &str) -> Self {
        Self::json(404, "Not Found", &json!({ "message": msg }))
    }

    fn method_not_allowed() -> Self {
        Self::json(
            405,
            "Method Not Allowed",
            &json!({ "message": "method not allowed" }),
        )
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).as_bytes());
        if let Some(ct) = self.content_type {
            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        if let Some(ref body) = self.body {
            out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        for (k, v) in &self.extra_headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        if let Some(ref body) = self.body {
            out.extend_from_slice(body);
        }
        out
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<(HttpRequest, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(anyhow!(
                "http request header exceeds {MAX_HEADER_BYTES} bytes"
            ));
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("http header read timeout"))??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(anyhow!("unexpected EOF reading http headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let body_start = header_end + 4;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| anyhow!("http headers are not valid UTF-8"))?;

    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing http request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing http method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("missing http target"))?
        .to_string();
    let _version = parts
        .next()
        .ok_or_else(|| anyhow!("missing http version"))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: usize = match headers.get("content-length") {
        None => 0,
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| anyhow!("invalid Content-Length '{v}'"))?,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(anyhow!(
            "http request body {content_length} exceeds {MAX_BODY_BYTES} bytes"
        ));
    }

    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| anyhow!("http body read timeout"))??;
        if n == 0 {
            return Err(anyhow!("unexpected EOF reading http body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let leftover = body.split_off(content_length);

    Ok(Some((
        HttpRequest {
            method,
            target,
            headers,
            body,
        },
        leftover,
    )))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Build mihomo-compatible single connection JSON.
/// Metadata is approximate (`network: "tcp"`, unavailable fields left empty).
fn connection_json(c: &crate::traffic::ConnSnapshot) -> Value {
    json!({
        "id": c.id,
        "metadata": {
            "network": "tcp",
            "type": "",
            "sourceIP": "",
            "destinationIP": "",
            "sourcePort": "",
            "destinationPort": "",
            "inboundIP": "",
            "inboundPort": "",
            "inboundName": "",
            "inboundUser": "",
            "host": "",
            "dnsMode": "",
            "uid": 0,
            "process": "",
            "processPath": "",
            "specialProxy": "",
            "specialRules": "",
            "remoteDestination": "",
            "sniffHost": ""
        },
        "upload": c.upload,
        "download": c.download,
        "start": crate::traffic::format_rfc3339_utc(c.start),
        "chains": [],
        "rule": "",
        "rulePayload": ""
    })
}

fn connections_snapshot_json() -> Value {
    let (upload_total, download_total) = crate::traffic::totals();
    let conns: Vec<Value> = crate::traffic::snapshot()
        .iter()
        .map(connection_json)
        .collect();
    json!({
        "downloadTotal": download_total,
        "uploadTotal": upload_total,
        "connections": conns
    })
}

fn is_ws_upgrade_attempt(req: &HttpRequest) -> bool {
    req.headers.contains_key("upgrade")
        || req.headers.contains_key("sec-websocket-key")
        || req.headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
}

fn ws_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Encode a single unmasked RFC6455 server->client frame (FIN=1).
fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let hdr_len = if len < 126 {
        2
    } else if len <= u16::MAX as usize {
        4
    } else {
        10
    };
    let mut out = Vec::with_capacity(hdr_len + len);
    out.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Parse one RFC6455 frame from `buf` if complete; returns `Ok(None)` when
/// more bytes are needed. Drains consumed bytes on success.
fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = (buf[1] & 0x7F) as usize;
    let (hdr_len, payload_len): (usize, u64) = if len7 < 126 {
        (2, len7 as u64)
    } else if len7 == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        (4, u16::from_be_bytes([buf[2], buf[3]]) as u64)
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        let n = u64::from_be_bytes(buf[2..10].try_into().unwrap());
        if (n & (1 << 63)) != 0 {
            return Err(anyhow!("ws frame length has MSB set"));
        }
        (10, n)
    };

    // RFC6455 §5.5: control frames (opcodes 0x8..=0xF) must have payload <= 125.
    if (opcode & 0x08) != 0 && payload_len > 125 {
        return Err(anyhow!("ws control frame payload exceeds 125 bytes"));
    }
    if payload_len > MAX_WS_CLIENT_FRAME as u64 {
        return Err(anyhow!("ws client frame payload exceeds limit"));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_len = hdr_len + mask_len + payload_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }

    let mut payload = buf[hdr_len + mask_len..total_len].to_vec();
    if masked {
        let mask = [
            buf[hdr_len],
            buf[hdr_len + 1],
            buf[hdr_len + 2],
            buf[hdr_len + 3],
        ];
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    buf.drain(..total_len);
    Ok(Some((opcode, payload)))
}

/// Cancel-safe RFC6455 frame reader over an `AsyncRead`.
struct WsFrameReader<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsFrameReader<R> {
    fn new(reader: R, leftover: Vec<u8>) -> Self {
        Self {
            reader,
            buf: leftover,
        }
    }

    async fn next_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>> {
        loop {
            if let Some(frame) = try_parse_ws_frame(&mut self.buf)? {
                return Ok(Some(frame));
            }
            if self.buf.len() > MAX_WS_CLIENT_FRAME + 14 {
                return Err(anyhow!("ws client frame buffer exceeded limit"));
            }
            let mut tmp = [0u8; 1024];
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<()> {
    let encoded = resp.encode();
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&encoded))
        .await
        .map_err(|_| anyhow!("http write timeout"))??;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn handle_ws_upgrade(
    mut stream: TcpStream,
    api: &ClashApi,
    req: &HttpRequest,
    path: &str,
    leftover: Vec<u8>,
) -> Result<()> {
    let origin = req.headers.get("origin").map(|s| s.as_str());
    let cors = api.cors_headers(origin, false);

    // Auth BEFORE upgrade (Bearer header or ?token=<secret> fallback for WS).
    if !api.check_ws_auth(req) {
        let mut resp = HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
        resp.extra_headers = cors;
        resp.extra_headers
            .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
        return write_http_response(&mut stream, &resp).await;
    }

    // Validate RFC6455 upgrade handshake.
    let valid_method = req.method == "GET";
    let valid_upgrade = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let valid_conn = req.headers.get("connection").is_some_and(|v| {
        v.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    });
    let ws_key = req
        .headers
        .get("sec-websocket-key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let Some(key) = ws_key.filter(|_| valid_method && valid_upgrade && valid_conn) else {
        let mut resp = HttpResponse::bad_request("invalid WebSocket upgrade request");
        resp.extra_headers = cors;
        return write_http_response(&mut stream, &resp).await;
    };

    let accept = ws_accept_key(key);
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (k, v) in &cors {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| anyhow!("ws handshake write timeout"))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| anyhow!("ws handshake flush timeout"))??;

    let (read_half, mut write_half) = stream.into_split();
    let mut ws_reader = WsFrameReader::new(read_half, leftover);
    let ws_sampler = crate::traffic::RateSampler::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let payload = if path == "/traffic" {
                    let (up, down) = ws_sampler.sample();
                    serde_json::to_vec(&json!({ "up": up, "down": down }))
                        .unwrap_or_else(|_| b"{\"up\":0,\"down\":0}".to_vec())
                } else {
                    serde_json::to_vec(&connections_snapshot_json())
                        .unwrap_or_else(|_| b"{}".to_vec())
                };
                let frame = encode_ws_frame(0x1, &payload);
                if tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&frame))
                    .await
                    .map_err(|_| anyhow!("ws write timeout"))
                    .and_then(|r| r.map_err(Into::into))
                    .is_err()
                {
                    break;
                }
                if tokio::time::timeout(IO_TIMEOUT, write_half.flush())
                    .await
                    .map_err(|_| anyhow!("ws flush timeout"))
                    .and_then(|r| r.map_err(Into::into))
                    .is_err()
                {
                    break;
                }
            }
            frame = ws_reader.next_frame() => {
                match frame {
                    Ok(Some((0x9, payload))) => {
                        // Ping -> Pong with identical payload.
                        let pong = encode_ws_frame(0xA, &payload);
                        if tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&pong))
                            .await
                            .map_err(|_| anyhow!("ws pong write timeout"))
                            .and_then(|r| r.map_err(Into::into))
                            .is_err()
                        {
                            break;
                        }
                        if tokio::time::timeout(IO_TIMEOUT, write_half.flush())
                            .await
                            .map_err(|_| anyhow!("ws pong flush timeout"))
                            .and_then(|r| r.map_err(Into::into))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some((0x8, payload))) => {
                        // Close -> echo status code if present and exit cleanly.
                        let close_payload = if payload.len() >= 2 { &payload[..2] } else { &[] };
                        let close = encode_ws_frame(0x8, close_payload);
                        let _ = tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&close)).await;
                        let _ = tokio::time::timeout(IO_TIMEOUT, write_half.flush()).await;
                        break;
                    }
                    Ok(Some(_)) => {
                        // Ignore Pong and client data frames.
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    let _ = write_half.shutdown().await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, api: Arc<ClashApi>) -> Result<()> {
    let (req, leftover) = match read_http_request(&mut stream).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(()),
        Err(e) => {
            let resp = HttpResponse::bad_request(&e.to_string());
            return write_http_response(&mut stream, &resp).await;
        }
    };

    let path = req.target.split('?').next().unwrap_or(&req.target);
    if (path == "/traffic" || path == "/connections")
        && req.method != "OPTIONS"
        && is_ws_upgrade_attempt(&req)
    {
        return handle_ws_upgrade(stream, &api, &req, path, leftover).await;
    }

    let resp = match api.dispatch_async(&req).await {
        Some(resp) => resp,
        None => api.dispatch(&req),
    };
    let res = write_http_response(&mut stream, &resp).await;
    drop(resp);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Registry;

    fn test_api(with_direct: bool) -> Arc<ClashApi> {
        let cfg = json!({
            "experimental": { "clash_api": { "external_controller": "127.0.0.1:0" } },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let mut registry = Registry::default();
        if with_direct {
            let ob = crate::outbound_basic::build(
                &json!({ "type": "direct", "tag": "direct" }),
                &registry,
            )
            .expect("direct build")
            .expect("direct outbound");
            registry.order.push("direct".to_string());
            registry.outbounds.insert("direct".to_string(), ob);
        }
        ClashApi::from_config(&cfg, registry)
            .expect("clash api config")
            .expect("clash api present")
    }

    fn req(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            target: target.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn api01_put_configs_is_501_not_fake_204() {
        let api = test_api(false);
        let resp = api.dispatch(&req("PUT", "/configs", &[], b"{\"path\":\"x.json\"}"));
        assert_eq!(resp.status, 501);
        // PATCH mode update remains implemented (regression).
        let resp = api.dispatch(&req("PATCH", "/configs", &[], b"{\"mode\":\"rule\"}"));
        assert_eq!(resp.status, 204);
        let resp = api.dispatch(&req("GET", "/configs", &[], b""));
        assert_eq!(resp.status, 200);
        // PATCH with non-mode fields: explicit 501, never silent 204.
        let resp = api.dispatch(&req(
            "PATCH",
            "/configs",
            &[],
            b"{\"mode\":\"rule\",\"port\":7890}",
        ));
        assert_eq!(resp.status, 501);
        // DELETE /connections/{id}: implemented; unknown id returns 404.
        let resp = api.dispatch(&req("DELETE", "/connections/abc-123", &[], b""));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn api02_delay_sync_dispatch_never_fakes_tcp_delay() {
        let api = test_api(true);
        // Sync dispatch cannot probe: explicit 501, never a TCP-only "delay"
        // number. The real HTTP probe runs on the async server path
        // (covered by clash_api_cli integration test).
        let resp = api.dispatch(&req(
            "GET",
            "/proxies/direct/delay?url=https://www.gstatic.com/generate_204&timeout=5000",
            &[],
            b"",
        ));
        assert_eq!(resp.status, 501);
        // Missing proxy: 404 first.
        let resp = api.dispatch(&req("GET", "/proxies/nope/delay", &[], b""));
        assert_eq!(resp.status, 404);
        // Group delay: explicit 501, not 404.
        let resp = api.dispatch(&req("GET", "/group/direct/delay", &[], b""));
        assert_eq!(resp.status, 501);
        let resp = api.dispatch(&req("POST", "/group/direct/delay", &[], b""));
        assert_eq!(resp.status, 405);
        // Missing group: 404 first, like /proxies/{name}/delay.
        let resp = api.dispatch(&req("GET", "/group/nope/delay", &[], b""));
        assert_eq!(resp.status, 404);
        let resp = api.dispatch(&req("GET", "/group/%ZZ/delay", &[], b""));
        assert_eq!(resp.status, 400);
    }

    #[test]
    fn cache_roundtrip_namespace_isolation_and_corrupt_recovery() {
        let dir = std::env::temp_dir().join(format!("sb-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let path_s = path.to_string_lossy().to_string();
        {
            let store = CacheStore::open(&path_s, "a").unwrap();
            store.set_mode("global").unwrap();
            store.set_selected("proxy", "node1").unwrap();
        }
        {
            let store = CacheStore::open(&path_s, "a").unwrap();
            let ns = store.namespace();
            assert_eq!(ns.mode.as_deref(), Some("global"));
            assert_eq!(ns.selected.get("proxy").map(|x| x.as_str()), Some("node1"));
            let other = CacheStore::open(&path_s, "b").unwrap();
            assert!(
                other.namespace().mode.is_none(),
                "cache_id namespaces must isolate"
            );
        }
        std::fs::write(&path, b"not json{{{").unwrap();
        let store = CacheStore::open(&path_s, "a").unwrap();
        assert!(store.namespace().mode.is_none());
        assert!(
            std::fs::read_dir(&dir).unwrap().any(|e| e
                .map(|e| e.file_name().to_string_lossy().contains("corrupt"))
                .unwrap_or(false)),
            "corrupt file must be moved aside, not silently deleted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_bbolt_three_tier_cache_id_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "sb-bbolt-3tier-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let path_s = path.to_string_lossy().to_string();

        // Seed default cache_id ("") plus an unknown upstream bucket `group_expand`.
        {
            let s0 = CacheStore::open(&path_s, "").unwrap();
            s0.mutate_tree_and_flush(|tree| {
                tree.ensure_bucket(b"group_expand")
                    .set_value(b"grp", b"\x01");
            })
            .unwrap();
            s0.set_mode("global").unwrap();
            s0.set_selected("sel", "node0").unwrap();
            let mut fip = HashMap::new();
            fip.insert("shared.example".to_string(), "198.18.0.2".to_string());
            s0.set_fakeip(fip).unwrap();
        }
        // Write to cache_id = "ns-a".
        {
            let sa = CacheStore::open(&path_s, "ns-a").unwrap();
            sa.set_mode("direct").unwrap();
            sa.set_selected("sel", "nodeA").unwrap();
        }

        // Verify exact bbolt v2 3-tier physical layout on disk.
        let raw = std::fs::read(&path).unwrap();
        let bf = BboltReader::parse(&raw).unwrap();
        // Tier 1: clash_mode is ALWAYS root bucket, keyed by "default" vs "\x00ns-a".
        let cm = bf.root.get_bucket(b"clash_mode").unwrap();
        assert_eq!(cm.get_value(b"default"), Some(b"global".as_slice()));
        assert_eq!(cm.get_value(b"\x00ns-a"), Some(b"direct".as_slice()));
        // Tier 2: selected in root for "" and in "\x00ns-a" for "ns-a".
        assert_eq!(
            bf.root.get_bucket(b"selected").unwrap().get_value(b"sel"),
            Some(b"node0".as_slice())
        );
        assert_eq!(
            bf.root
                .get_bucket(b"\x00ns-a")
                .unwrap()
                .get_bucket(b"selected")
                .unwrap()
                .get_value(b"sel"),
            Some(b"nodeA".as_slice())
        );
        // Tier 3: fakeip_* ALWAYS root-level shared across cache_ids.
        assert_eq!(
            bf.root
                .get_bucket(b"fakeip_domain4")
                .unwrap()
                .get_value(b"shared.example"),
            Some([198u8, 18, 0, 2].as_slice())
        );
        assert_eq!(
            bf.root
                .get_bucket(b"fakeip_address")
                .unwrap()
                .get_value(&[198u8, 18, 0, 2]),
            Some(b"shared.example".as_slice())
        );
        // Unknown bucket `group_expand` survived untouched.
        assert_eq!(
            bf.root
                .get_bucket(b"group_expand")
                .unwrap()
                .get_value(b"grp"),
            Some(b"\x01".as_slice())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_legacy_json_auto_migration_and_backup() {
        let dir = std::env::temp_dir().join(format!(
            "sb-legacy-mig-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let path_s = path.to_string_lossy().to_string();

        let legacy = json!({
            "version": 1,
            "namespaces": {
                "": {
                    "mode": "global",
                    "selected": {"proxy": "jp"},
                    "fakeip": {"legacy.test": "198.18.0.5"},
                    "dns": null
                },
                "work": {
                    "mode": "direct",
                    "selected": {"proxy": "us"},
                    "fakeip": {},
                    "dns": null
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let store = CacheStore::open(&path_s, "").unwrap();
        assert_eq!(store.namespace().mode.as_deref(), Some("global"));
        assert_eq!(
            store.namespace().selected.get("proxy").map(|s| s.as_str()),
            Some("jp")
        );
        assert_eq!(
            store
                .namespace()
                .fakeip
                .get("legacy.test")
                .map(|s| s.as_str()),
            Some("198.18.0.5")
        );

        // Backup `.json.bak-*` must exist and `cache.db` must now be valid bbolt v2.
        let has_bak = std::fs::read_dir(&dir).unwrap().any(|e| {
            e.ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|n| n.starts_with("cache.db.json.bak-"))
        });
        assert!(has_bak, "legacy JSON backup file must be created");
        let on_disk = std::fs::read(&path).unwrap();
        assert!(
            crate::cache_bbolt::looks_like_bbolt(&on_disk),
            "migrated cache.db must be valid bbolt v2"
        );
        let work_store = CacheStore::open(&path_s, "work").unwrap();
        assert_eq!(work_store.namespace().mode.as_deref(), Some("direct"));
        assert_eq!(
            work_store
                .namespace()
                .selected
                .get("proxy")
                .map(|s| s.as_str()),
            Some("us")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_corrupt_moves_aside_no_panic() {
        let dir = std::env::temp_dir().join(format!(
            "sb-corrupt-bbolt-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let path_s = path.to_string_lossy().to_string();

        // Write a truncated/tampered bbolt-like file.
        let mut bad = BboltWriter::encode(&BboltTree::new(), DEFAULT_PAGE_SIZE, 2).unwrap();
        bad[20] ^= 0xFF;
        bad[DEFAULT_PAGE_SIZE + 20] ^= 0xFF;
        std::fs::write(&path, &bad).unwrap();

        let store = CacheStore::open(&path_s, "").unwrap();
        assert!(store.namespace().mode.is_none());
        let has_corrupt = std::fs::read_dir(&dir).unwrap().any(|e| {
            e.ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|n| n.starts_with("cache.db.corrupt-"))
        });
        assert!(has_corrupt, "corrupt bbolt file must be moved aside");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_check_mode_zero_disk_mutation() {
        let dir = std::env::temp_dir().join(format!(
            "sb-check-ro-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");

        let cfg = json!({
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": path.to_str().unwrap()
                }
            }
        });

        // 1. Missing cache.db: check must NOT create cache.db or cache.db.lock.
        assert!(crate::engine::check(&cfg).is_ok());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        // 2. Legacy JSON cache.db: check must NOT migrate or create .json.bak.
        let legacy_bytes = serde_json::to_vec(&json!({
            "version": 1,
            "namespaces": { "": { "mode": "global", "selected": {}, "fakeip": {} } }
        }))
        .unwrap();
        std::fs::write(&path, &legacy_bytes).unwrap();
        assert!(crate::engine::check(&cfg).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // 3. Corrupt cache.db: check must NOT rename to .corrupt-*.
        let corrupt_bytes = b"corrupt-non-bbolt-bytes".to_vec();
        std::fs::write(&path, &corrupt_bytes).unwrap();
        assert!(crate::engine::check(&cfg).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), corrupt_bytes);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api04_websocket_endpoints_are_501_in_sync_dispatch() {
        let api = test_api(false);
        // /logs and /memory remain unimplemented everywhere (501);
        // /traffic and /connections WS upgrades require the async server path
        // (501 in sync dispatch, real RFC6455 101 in handle_connection).
        for path in ["/traffic", "/logs", "/memory", "/connections"] {
            let resp = api.dispatch(&req(
                "GET",
                path,
                &[
                    ("upgrade", "websocket"),
                    ("connection", "Upgrade"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ("sec-websocket-version", "13"),
                ],
                b"",
            ));
            assert_eq!(
                resp.status, 501,
                "{path} must not fake a WS stream in sync dispatch"
            );
        }
        // Non-WS /logs and /memory stay 501 as well.
        for path in ["/logs", "/memory"] {
            let resp = api.dispatch(&req("GET", path, &[], b""));
            assert_eq!(resp.status, 501, "{path} must remain 501");
        }
    }

    fn test_api_with_secret(secret: &str) -> Arc<ClashApi> {
        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "secret": secret
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        ClashApi::from_config(&cfg, Registry::default())
            .expect("clash api config")
            .expect("clash api present")
    }

    #[test]
    fn ws_frame_encoding_and_parsing_all_length_tiers() {
        for len in [0usize, 1, 125, 126, 1024, 65_535, 65_536] {
            let payload = vec![0x5Au8; len];
            let frame = encode_ws_frame(0x1, &payload);
            assert_eq!(frame[0], 0x81);
            if len < 126 {
                assert_eq!(frame[1], len as u8);
                assert_eq!(frame.len(), 2 + len);
            } else if len <= 65_535 {
                assert_eq!(frame[1], 126);
                assert_eq!(u16::from_be_bytes([frame[2], frame[3]]) as usize, len);
                assert_eq!(frame.len(), 4 + len);
            } else {
                assert_eq!(frame[1], 127);
                assert_eq!(
                    u64::from_be_bytes(frame[2..10].try_into().unwrap()) as usize,
                    len
                );
                assert_eq!(frame.len(), 10 + len);
            }
        }
        // RFC6455 section 1.3 test vector for Sec-WebSocket-Accept.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn connections_snapshot_and_delete_via_dispatch() {
        let api = test_api(false);
        let before_ids: std::collections::HashSet<String> = crate::traffic::snapshot()
            .into_iter()
            .map(|c| c.id)
            .collect();

        // Spawn a live counted relay.
        let permit = crate::relay::try_acquire_established().expect("established permit");
        let (mut ca, mut ra) = tokio::io::duplex(65_536);
        let (mut cb, mut rb) = tokio::io::duplex(65_536);
        let task = tokio::spawn(async move {
            crate::relay::relay_bidirectional_with_permit(&mut ra, &mut rb, permit).await
        });

        // Transfer distinct upload (a->b) and download (b->a) byte counts.
        ca.write_all(&vec![b'a'; 777]).await.unwrap();
        let mut buf_up = vec![0u8; 777];
        cb.read_exact(&mut buf_up).await.unwrap();
        cb.write_all(&vec![b'b'; 1234]).await.unwrap();
        let mut buf_dn = vec![0u8; 1234];
        ca.read_exact(&mut buf_dn).await.unwrap();

        // Find our connection via GET /connections.
        let mut conn_id = None;
        for _ in 0..50 {
            let resp = api.dispatch(&req("GET", "/connections", &[], b""));
            assert_eq!(resp.status, 200);
            let body: Value = serde_json::from_slice(resp.body.as_ref().unwrap()).unwrap();
            assert!(body["uploadTotal"].is_u64());
            assert!(body["downloadTotal"].is_u64());
            if let Some(arr) = body["connections"].as_array() {
                if let Some(found) = arr.iter().find(|c| {
                    let id = c["id"].as_str().unwrap_or("");
                    !before_ids.contains(id) && c["upload"] == 777 && c["download"] == 1234
                }) {
                    assert_eq!(found["metadata"]["network"], "tcp");
                    assert_eq!(found["metadata"]["host"], "");
                    assert!(found["start"].as_str().unwrap_or("").ends_with('Z'));
                    conn_id = Some(found["id"].as_str().unwrap().to_string());
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id = conn_id.expect("live relay must appear in GET /connections");

        // GET /connections/{id} returns single connection JSON.
        let single = api.dispatch(&req("GET", &format!("/connections/{id}"), &[], b""));
        assert_eq!(single.status, 200);
        let sj: Value = serde_json::from_slice(single.body.as_ref().unwrap()).unwrap();
        assert_eq!(sj["id"], id);
        assert_eq!(sj["upload"], 777);
        assert_eq!(sj["download"], 1234);

        // DELETE /connections/{id} terminates the idle relay promptly.
        let del = api.dispatch(&req("DELETE", &format!("/connections/{id}"), &[], b""));
        assert_eq!(del.status, 204);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("DELETE /connections/{id} must terminate idle relay promptly")
            .unwrap()
            .unwrap();
        assert_eq!(res, (777, 1234));

        // After relay ends, connection disappears and GET/DELETE return 404.
        let gone = api.dispatch(&req("GET", &format!("/connections/{id}"), &[], b""));
        assert_eq!(gone.status, 404);
        let del_again = api.dispatch(&req("DELETE", &format!("/connections/{id}"), &[], b""));
        assert_eq!(del_again.status, 404);
        drop((ca, cb));
    }

    #[test]
    fn get_traffic_reports_real_directional_rate() {
        let api = test_api(false);
        // First call initializes baseline and returns numeric up/down.
        let r0 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r0.status, 200);
        let j0: Value = serde_json::from_slice(r0.body.as_ref().unwrap()).unwrap();
        assert!(j0["up"].is_u64());
        assert!(j0["down"].is_u64());

        // Inject upload bytes and set last sample 1 second earlier deterministically.
        let (up0, down0) = crate::traffic::totals();
        let guard = crate::traffic::register_guard();
        crate::traffic::add(guard.entry(), 50_000, 0);
        api.rate_sampler.set_last_for_test(
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(std::time::Instant::now),
            up0,
            down0,
        );
        let r1 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r1.status, 200);
        let j1: Value = serde_json::from_slice(r1.body.as_ref().unwrap()).unwrap();
        assert!(
            j1["up"].as_u64().unwrap() >= 40_000,
            "expected upload rate > 0, got {j1}"
        );

        // Now inject download bytes and sample again.
        let (up1, down1) = crate::traffic::totals();
        crate::traffic::add(guard.entry(), 0, 80_000);
        api.rate_sampler.set_last_for_test(
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(std::time::Instant::now),
            up1,
            down1,
        );
        let r2 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r2.status, 200);
        let j2: Value = serde_json::from_slice(r2.body.as_ref().unwrap()).unwrap();
        assert!(
            j2["down"].as_u64().unwrap() >= 60_000,
            "expected download rate > 0, got {j2}"
        );
        drop(guard);
    }

    async fn read_ws_http_head(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        loop {
            if let Some(pos) = find_header_end(&buf) {
                let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
                let rest = buf[pos + 4..].to_vec();
                return (head, rest);
            }
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
                .await
                .expect("read ws head timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF reading ws head");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn build_masked_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x80 | (opcode & 0x0F));
        assert!(payload.len() < 126);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[tokio::test]
    async fn websocket_traffic_and_connections_stream_and_control_frames() {
        let api = test_api(false);
        let (addr, handle) = api.spawn().await.expect("spawn clash api");

        // 1. /traffic WS upgrade + RFC6455 accept key + first text frame + ping/pong + close.
        let mut s = TcpStream::connect(addr).await.unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let req_str = format!(
            "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req_str.as_bytes()).await.unwrap();
        let (head, leftover) = read_ws_http_head(&mut s).await;
        assert!(
            head.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got: {head}"
        );
        assert!(
            head.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")),
            "missing/wrong Sec-WebSocket-Accept: {head}"
        );

        let (read_half, mut write_half) = s.into_split();
        let mut reader = WsFrameReader::new(read_half, leftover);
        let (op, payload) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
            .await
            .expect("first /traffic ws frame timeout")
            .unwrap()
            .expect("expected ws text frame");
        assert_eq!(op, 0x1, "expected text frame");
        let j: Value = serde_json::from_slice(&payload).unwrap();
        assert!(j["up"].is_u64(), "up must be numeric: {j}");
        assert!(j["down"].is_u64(), "down must be numeric: {j}");

        // Send masked Ping -> expect Pong with identical payload.
        let ping = build_masked_client_frame(0x9, b"ping-data");
        write_half.write_all(&ping).await.unwrap();
        loop {
            let (op, p) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
                .await
                .expect("pong timeout")
                .unwrap()
                .expect("expected pong frame");
            if op == 0xA {
                assert_eq!(p, b"ping-data");
                break;
            }
        }

        // Send masked Close -> expect Close reply and clean EOF.
        let close = build_masked_client_frame(0x8, &1000u16.to_be_bytes());
        write_half.write_all(&close).await.unwrap();
        loop {
            let (op, p) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
                .await
                .expect("close reply timeout")
                .unwrap()
                .expect("expected close frame");
            if op == 0x8 {
                assert_eq!(p, 1000u16.to_be_bytes());
                break;
            }
        }

        // 2. /connections WS upgrade + first text frame has downloadTotal/uploadTotal/connections.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let req2 = format!(
            "GET /connections HTTP/1.1\r\nHost: {addr}\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let (head2, leftover2) = read_ws_http_head(&mut s2).await;
        assert!(head2.starts_with("HTTP/1.1 101 "));
        let (r2, _w2) = s2.into_split();
        let mut reader2 = WsFrameReader::new(r2, leftover2);
        let (op2, payload2) = tokio::time::timeout(Duration::from_secs(3), reader2.next_frame())
            .await
            .expect("first /connections ws frame timeout")
            .unwrap()
            .expect("expected /connections text frame");
        assert_eq!(op2, 0x1);
        let cj: Value = serde_json::from_slice(&payload2).unwrap();
        assert!(cj["downloadTotal"].is_u64());
        assert!(cj["uploadTotal"].is_u64());
        assert!(cj["connections"].is_array());

        // 3. Malformed WS upgrade (missing Sec-WebSocket-Key) -> 400.
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        let bad_req = format!(
            "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        );
        s3.write_all(bad_req.as_bytes()).await.unwrap();
        let (head3, _) = read_ws_http_head(&mut s3).await;
        assert!(
            head3.starts_with("HTTP/1.1 400 "),
            "expected 400 for missing key, got: {head3}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn traffic_and_connections_auth_enforcement_rest_and_ws() {
        let api = test_api_with_secret("s3cr3t");
        let (addr, handle) = api
            .clone()
            .spawn()
            .await
            .expect("spawn clash api with secret");

        // Plain GET without auth -> 401.
        for ep in ["/traffic", "/connections", "/traffic?token=s3cr3t"] {
            let resp = api.dispatch(&req("GET", ep, &[], b""));
            assert_eq!(
                resp.status, 401,
                "{ep} must require Bearer auth on plain REST"
            );
        }

        // WS upgrade without auth -> 401 BEFORE 101.
        for ep in ["/traffic", "/connections"] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let raw = format!(
                "GET {ep} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(raw.as_bytes()).await.unwrap();
            let (head, _) = read_ws_http_head(&mut s).await;
            assert!(
                head.starts_with("HTTP/1.1 401 "),
                "WS {ep} without auth must return 401, got: {head}"
            );
        }

        // WS upgrade with ?token=s3cr3t -> 101 + valid first frame.
        let mut s_tok = TcpStream::connect(addr).await.unwrap();
        let raw_tok = format!(
            "GET /traffic?token=s3cr3t HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s_tok.write_all(raw_tok.as_bytes()).await.unwrap();
        let (head_tok, leftover_tok) = read_ws_http_head(&mut s_tok).await;
        assert!(
            head_tok.starts_with("HTTP/1.1 101 "),
            "WS ?token= auth must upgrade, got: {head_tok}"
        );
        let (rt, _wt) = s_tok.into_split();
        let mut reader_t = WsFrameReader::new(rt, leftover_tok);
        let (op, payload) = tokio::time::timeout(Duration::from_secs(3), reader_t.next_frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(op, 0x1);
        let j: Value = serde_json::from_slice(&payload).unwrap();
        assert!(j["up"].is_u64() && j["down"].is_u64());

        // WS upgrade with Authorization: Bearer s3cr3t -> 101.
        let mut s_hdr = TcpStream::connect(addr).await.unwrap();
        let raw_hdr = format!(
            "GET /connections HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer s3cr3t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s_hdr.write_all(raw_hdr.as_bytes()).await.unwrap();
        let (head_hdr, _) = read_ws_http_head(&mut s_hdr).await;
        assert!(
            head_hdr.starts_with("HTTP/1.1 101 "),
            "WS Bearer auth must upgrade, got: {head_hdr}"
        );

        handle.abort();
    }

    #[test]
    fn from_config_and_snapshot_reject_malformed_types_and_ranges() {
        let with_clash = |extra: Value| -> Value {
            let mut obj = json!({
                "experimental": { "clash_api": { "external_controller": "127.0.0.1:0" } }
            });
            if let (Some(dst), Some(src)) = (obj.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            obj
        };

        // Non-object top-level config rejects on both ConfigSnapshot and ClashApi.
        for bad_root in [json!(null), json!([]), json!("cfg"), json!(42)] {
            assert!(
                ConfigSnapshot::from_config(&bad_root).is_err(),
                "ConfigSnapshot must reject non-object root {bad_root}"
            );
            assert!(
                ClashApi::from_config(&bad_root, Registry::default()).is_err(),
                "ClashApi::from_config must reject non-object root {bad_root}"
            );
        }

        // Malformed inbounds / listen_port / type / listen / log / route must all
        // fail loud on direct ClashApi::from_config (matching Engine::new).
        let bad_cases: &[(&str, Value)] = &[
            ("inbounds object", json!({ "inbounds": {} })),
            ("inbounds string", json!({ "inbounds": "socks" })),
            ("inbounds int", json!({ "inbounds": 123 })),
            ("inbounds item int", json!({ "inbounds": [123] })),
            ("inbounds item string", json!({ "inbounds": ["socks"] })),
            ("inbounds item null", json!({ "inbounds": [null] })),
            (
                "listen_port string",
                json!({ "inbounds": [{ "type": "socks", "listen_port": "1080" }] }),
            ),
            (
                "listen_port negative",
                json!({ "inbounds": [{ "type": "socks", "listen_port": -1 }] }),
            ),
            (
                "listen_port bool",
                json!({ "inbounds": [{ "type": "http", "listen_port": true }] }),
            ),
            (
                "listen_port overflow u16",
                json!({ "inbounds": [{ "type": "mixed", "listen_port": 70000 }] }),
            ),
            (
                "listen_port 65536",
                json!({ "inbounds": [{ "type": "socks", "listen_port": 65536 }] }),
            ),
            (
                "inbound type int",
                json!({ "inbounds": [{ "type": 123, "listen_port": 1080 }] }),
            ),
            (
                "inbound listen int",
                json!({ "inbounds": [{ "type": "socks", "listen": 123, "listen_port": 1080 }] }),
            ),
            (
                "inbound listen bad ip",
                json!({ "inbounds": [{ "type": "socks", "listen": "not-an-ip", "listen_port": 1080 }] }),
            ),
            (
                "tun with listen_port",
                json!({ "inbounds": [{ "type": "tun", "listen_port": 1080 }] }),
            ),
            (
                "tun with listen",
                json!({ "inbounds": [{ "type": "tun", "listen": "127.0.0.1" }] }),
            ),
            ("log non-object", json!({ "log": "info" })),
            ("log.level non-string", json!({ "log": { "level": 123 } })),
            (
                "log.level unknown",
                json!({ "log": { "level": "verbose" } }),
            ),
            ("route non-object", json!({ "route": [] })),
            ("route.final non-string", json!({ "route": { "final": 1 } })),
            ("route.rules non-array", json!({ "route": { "rules": {} } })),
            (
                "route.rules item non-object",
                json!({ "route": { "rules": [123] } }),
            ),
            (
                "route.rules outbound non-string",
                json!({ "route": { "rules": [{ "outbound": 123 }] } }),
            ),
            (
                "route.rules action non-string",
                json!({ "route": { "rules": [{ "action": true }] } }),
            ),
            (
                "route.rules type non-string",
                json!({ "route": { "rules": [{ "type": 99 }] } }),
            ),
            (
                "route.rules mode non-string",
                json!({ "route": { "rules": [{ "type": "logical", "mode": 1 }] } }),
            ),
        ];

        for (label, extra) in bad_cases {
            let cfg = with_clash(extra.clone());
            // Verify shared `mode` is not mutated on failure.
            let mode = Arc::new(RwLock::new("direct".to_string()));
            let res = ClashApi::from_config_with_mode(&cfg, Registry::default(), mode.clone());
            assert!(
                res.is_err(),
                "ClashApi::from_config_with_mode must reject {label}: {cfg}"
            );
            assert_eq!(
                *mode.read().unwrap(),
                "direct",
                "failed ClashApi build must not mutate shared mode ({label})"
            );
            // Engine::new must also reject the exact same malformed config.
            assert!(
                crate::engine::Engine::new(&cfg).is_err(),
                "Engine::new must reject {label}: {cfg}"
            );
        }

        // Valid direct construction populates ConfigSnapshot & /configs & /rules accurately.
        let good = json!({
            "log": { "level": "debug" },
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:0", "default_mode": "global" }
            },
            "inbounds": [
                { "type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 8080 },
                { "type": "socks", "tag": "socks-in", "listen": "::", "listen_port": 1080 },
                { "type": "mixed", "tag": "mixed-in", "listen": "", "listen_port": 7890 },
                { "type": "tun", "tag": "tun-in" }
            ],
            "route": {
                "final": "direct",
                "rules": [
                    { "domain_suffix": ["example.com"], "outbound": "direct" }
                ]
            }
        });
        let snap = ConfigSnapshot::from_config(&good).expect("valid snapshot");
        assert_eq!(snap.port, 8080);
        assert_eq!(snap.socks_port, 1080);
        assert_eq!(snap.mixed_port, 7890);
        assert!(snap.allow_lan);
        assert!(snap.ipv6);
        assert_eq!(snap.log_level, "debug");

        let api = ClashApi::from_config(&good, Registry::default())
            .expect("valid clash api")
            .expect("clash api present");
        let resp = api.dispatch(&req("GET", "/configs", &[], b""));
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(resp.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["port"], 8080);
        assert_eq!(body["socks-port"], 1080);
        assert_eq!(body["mixed-port"], 7890);
        assert_eq!(body["allow-lan"], true);
        assert_eq!(body["ipv6"], true);
        assert_eq!(body["log-level"], "debug");
        assert_eq!(body["mode"], "global");

        let rules_resp = api.dispatch(&req("GET", "/rules", &[], b""));
        assert_eq!(rules_resp.status, 200);
        let rules_body: Value = serde_json::from_slice(rules_resp.body.as_ref().unwrap()).unwrap();
        assert_eq!(rules_body["rules"].as_array().unwrap().len(), 1);
    }

    // -----------------------------------------------------------------------
    // store_dns persistence, cache_id isolation, corrupt recovery, coexistence
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn store_dns_persist_restore_cache_id_isolation_and_coexistence() {
        let dir = std::env::temp_dir().join(format!(
            "sb-store-dns-coexist-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("cache.db");

        let make_cfg = |cache_id: &str| {
            json!({
                "dns": {
                    "servers": [
                        { "tag": "fake", "type": "fakeip", "inet4_range": "198.18.0.0/16" }
                    ],
                    "final": "fake"
                },
                "experimental": {
                    "cache_file": {
                        "enabled": true,
                        "path": cache_path.to_str().unwrap(),
                        "cache_id": cache_id,
                        "store_fakeip": true,
                        "store_dns": true
                    },
                    "clash_api": {
                        "external_controller": "127.0.0.1:0",
                        "default_mode": "rule"
                    }
                },
                "outbounds": [
                    { "type": "direct", "tag": "direct1" },
                    { "type": "direct", "tag": "direct2" },
                    {
                        "type": "selector",
                        "tag": "sel",
                        "outbounds": ["direct1", "direct2"],
                        "default": "direct1"
                    }
                ]
            })
        };

        let ips_a: Vec<std::net::IpAddr> = vec!["192.0.2.11".parse().unwrap()];
        let fake_ip: std::net::IpAddr;
        {
            let eng = crate::engine::Engine::new(&make_cfg("ns-a")).unwrap();
            let api = eng.clash_api().unwrap();
            // Switch mode and selector via Clash API.
            assert_eq!(
                api.dispatch(&req("PATCH", "/configs", &[], b"{\"mode\":\"global\"}"))
                    .status,
                204
            );
            assert_eq!(
                api.dispatch(&req("PUT", "/proxies/sel", &[], b"{\"name\":\"direct2\"}"))
                    .status,
                204
            );
            // Allocate a FakeIP and seed a DNS cache entry.
            let dns = eng.router.dns_client();
            let fake_ips = dns.lookup("fake-coexist.example").await.unwrap();
            assert_eq!(fake_ips.len(), 1);
            fake_ip = fake_ips[0];
            dns.seed_lookup_cache_for_test("dns-a.example", ips_a.clone(), 600);
            api.flush_persisted_cache();
        }

        // Restart with the same cache_id ("ns-a"): mode, selector, fakeip, and dns
        // must all be restored without overwriting one another.
        {
            let eng2 = crate::engine::Engine::new(&make_cfg("ns-a")).unwrap();
            let api2 = eng2.clash_api().unwrap();
            assert_eq!(api2.mode(), "global");
            let sel_resp = api2.dispatch(&req("GET", "/proxies/sel", &[], b""));
            let sel_json: Value = serde_json::from_slice(sel_resp.body.as_ref().unwrap()).unwrap();
            assert_eq!(sel_json["now"], "direct2");
            let dns2 = eng2.router.dns_client();
            assert_eq!(
                dns2.reverse_fakeip(fake_ip).as_deref(),
                Some("fake-coexist.example")
            );
            assert_eq!(
                dns2.get_lookup_cache_for_test("dns-a.example"),
                Some(ips_a.clone())
            );
        }

        // Open with a different cache_id ("ns-b") on the same cache.db:
        // mode, selected, and dns_cache are isolated per cache_id, while
        // root-level fakeip_* buckets are shared across cache_ids (upstream 1.14.11 layout).
        let ips_b: Vec<std::net::IpAddr> = vec!["192.0.2.22".parse().unwrap()];
        {
            let eng_b = crate::engine::Engine::new(&make_cfg("ns-b")).unwrap();
            let api_b = eng_b.clash_api().unwrap();
            assert_eq!(api_b.mode(), "rule");
            let dns_b = eng_b.router.dns_client();
            assert!(dns_b.get_lookup_cache_for_test("dns-a.example").is_none());
            assert_eq!(
                dns_b.reverse_fakeip(fake_ip).as_deref(),
                Some("fake-coexist.example")
            );
            dns_b.seed_lookup_cache_for_test("dns-b.example", ips_b.clone(), 600);
            api_b.flush_persisted_cache();
        }

        // Re-open "ns-a": flushing "ns-b" must not clobber "ns-a".
        {
            let eng_a2 = crate::engine::Engine::new(&make_cfg("ns-a")).unwrap();
            assert_eq!(
                eng_a2
                    .router
                    .dns_client()
                    .get_lookup_cache_for_test("dns-a.example"),
                Some(ips_a)
            );
            assert!(eng_a2
                .router
                .dns_client()
                .get_lookup_cache_for_test("dns-b.example")
                .is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_dns_false_no_write_and_corrupt_or_expired_safe_startup() {
        let dir = std::env::temp_dir().join(format!(
            "sb-store-dns-edge-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("cache.db");

        // 1. store_dns=false must not write cache.db on flush.
        let cfg_off = json!({
            "dns": { "servers": [{ "tag": "x", "address": "127.0.0.1" }] },
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": cache_path.to_str().unwrap(),
                    "store_dns": false
                },
                "clash_api": { "external_controller": "127.0.0.1:0" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        {
            let eng = crate::engine::Engine::new(&cfg_off).unwrap();
            eng.router.dns_client().seed_lookup_cache_for_test(
                "no-persist.example",
                vec!["192.0.2.33".parse().unwrap()],
                300,
            );
            eng.clash_api().unwrap().flush_persisted_cache();
            assert!(
                !cache_path.exists(),
                "store_dns=false must not write cache.db"
            );
        }

        // 2. Corrupt dns subfield inside valid cache.db does not panic or block startup,
        //    and preserves other fields (mode).
        let corrupt_dns_db = json!({
            "version": 1,
            "namespaces": {
                "": {
                    "mode": "direct",
                    "selected": {},
                    "fakeip": {},
                    "dns": { "version": 999, "lookup": "bad" }
                }
            }
        });
        std::fs::write(&cache_path, serde_json::to_vec(&corrupt_dns_db).unwrap()).unwrap();
        let cfg_on = json!({
            "dns": { "servers": [{ "tag": "x", "address": "127.0.0.1" }] },
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": cache_path.to_str().unwrap(),
                    "store_dns": true
                },
                "clash_api": { "external_controller": "127.0.0.1:0" }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        {
            let eng = crate::engine::Engine::new(&cfg_on).unwrap();
            assert_eq!(eng.clash_api().unwrap().mode(), "direct");
        }

        // 3. Expired DNS entry on disk is dropped on startup.
        let expired_db = json!({
            "version": 1,
            "namespaces": {
                "": {
                    "mode": "rule",
                    "selected": {},
                    "fakeip": {},
                    "dns": {
                        "version": 1,
                        "lookup": [{
                            "key": {
                                "server_key": "",
                                "strategy": "prefer_ipv4",
                                "host": "expired.example",
                                "ecs": null,
                                "rewrite_ttl": null
                            },
                            "ips": ["192.0.2.44"],
                            "inserted_at_ms": 1,
                            "expires_at_ms": 2
                        }],
                        "wire": []
                    }
                }
            }
        });
        std::fs::write(&cache_path, serde_json::to_vec(&expired_db).unwrap()).unwrap();
        {
            let eng = crate::engine::Engine::new(&cfg_on).unwrap();
            assert!(eng
                .router
                .dns_client()
                .get_lookup_cache_for_test("expired.example")
                .is_none());
        }

        // 4. Completely corrupt (non-JSON) cache.db does not panic or block startup.
        std::fs::write(&cache_path, b"{{not valid json!!!").unwrap();
        {
            let eng = crate::engine::Engine::new(&cfg_on).unwrap();
            assert_eq!(eng.clash_api().unwrap().mode(), "rule");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // external_ui_download loopback + zip slip + zip bomb tests
    // -----------------------------------------------------------------------

    struct TestZipEntry<'a> {
        name: &'a str,
        data: &'a [u8],
        deflate: bool,
        unix_symlink: bool,
        spoof_uncomp_size: Option<u32>,
    }

    fn build_test_zip(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
        use std::io::Write as _;

        let mut out = Vec::new();
        let mut cd = Vec::new();

        for entry in entries {
            let lh_offset = out.len() as u32;
            let mut crc = flate2::Crc::new();
            crc.update(entry.data);
            let crc32 = crc.sum();

            let (method, compressed): (u16, Vec<u8>) = if entry.deflate {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(entry.data).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, entry.data.to_vec())
            };

            let comp_size = compressed.len() as u32;
            let uncomp_size = entry.spoof_uncomp_size.unwrap_or(entry.data.len() as u32);
            let name_bytes = entry.name.as_bytes();
            let name_len = name_bytes.len() as u16;

            // Local File Header (30 bytes + name + compressed data)
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc32.to_le_bytes());
            out.extend_from_slice(&comp_size.to_le_bytes());
            out.extend_from_slice(&uncomp_size.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);

            // Central Directory File Header (46 bytes + name)
            let version_made_by: u16 = if entry.unix_symlink {
                (3 << 8) | 20
            } else {
                20
            };
            let ext_attr: u32 = if entry.unix_symlink {
                0o120777u32 << 16
            } else {
                0
            };
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc32.to_le_bytes());
            cd.extend_from_slice(&comp_size.to_le_bytes());
            cd.extend_from_slice(&uncomp_size.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&lh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory (22 bytes)
        let count = entries.len() as u16;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    async fn spawn_loopback_http_server(
        zip_body: Vec<u8>,
        status: &'static str,
        redirect_from: Option<&'static str>,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = zip_body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req_line = std::str::from_utf8(&buf[..n])
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    if let Some(redir) = redirect_from {
                        if path == redir {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: /final.zip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                            return;
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                });
            }
        });
        (addr, hits, handle)
    }

    async fn http_get_local(addr: SocketAddr, path: &str) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
            .await
            .unwrap()
            .unwrap();
        let sep = find_header_end(&raw).expect("valid http response");
        let head = String::from_utf8(raw[..sep].to_vec()).unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        (status, head, raw[sep + 4..].to_vec())
    }

    #[tokio::test]
    async fn external_ui_download_extracts_and_serves_ui_from_loopback() {
        let base = std::env::temp_dir().join(format!(
            "sb-ui-dl-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. GitHub-style single-top-level-dir archive with Deflate + 302 redirect.
        let gh_zip = build_test_zip(&[
            TestZipEntry {
                name: "metacubexd-gh-pages/",
                data: b"",
                deflate: false,
                unix_symlink: false,
                spoof_uncomp_size: None,
            },
            TestZipEntry {
                name: "metacubexd-gh-pages/index.html",
                data: b"<html><body>hello clash ui</body></html>",
                deflate: true,
                unix_symlink: false,
                spoof_uncomp_size: None,
            },
            TestZipEntry {
                name: "metacubexd-gh-pages/assets/app.js",
                data: b"console.log('ui-ready');",
                deflate: true,
                unix_symlink: false,
                spoof_uncomp_size: None,
            },
        ]);
        let (zip_addr, hits, zip_srv) =
            spawn_loopback_http_server(gh_zip, "200 OK", Some("/archive.zip")).await;

        let ui_dir = base.join("ui-nonexistent");
        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": ui_dir.to_str().unwrap(),
                    "external_ui_download_url": format!("http://{zip_addr}/archive.zip")
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api = ClashApi::from_config(&cfg, Registry::default())
            .unwrap()
            .unwrap();
        let (api_addr, api_handle) = api.clone().spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), api.wait_external_ui_ready())
            .await
            .expect("ui download must finish promptly");
        assert!(
            hits.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "expected redirect + zip fetch"
        );

        let (st, head, body) = http_get_local(api_addr, "/ui/").await;
        assert_eq!(st, 200);
        assert!(head.contains("text/html"));
        assert_eq!(body, b"<html><body>hello clash ui</body></html>");

        let (st_js, head_js, body_js) = http_get_local(api_addr, "/ui/assets/app.js").await;
        assert_eq!(st_js, 200);
        assert!(head_js.contains("application/javascript"));
        assert_eq!(body_js, b"console.log('ui-ready');");
        api_handle.abort();
        zip_srv.abort();

        // 2. Existing non-empty external_ui must NOT re-download.
        let replacement_zip = build_test_zip(&[TestZipEntry {
            name: "index.html",
            data: b"SHOULD NOT OVERWRITE",
            deflate: false,
            unix_symlink: false,
            spoof_uncomp_size: None,
        }]);
        let (zip_addr2, hits2, zip_srv2) =
            spawn_loopback_http_server(replacement_zip, "200 OK", None).await;
        let cfg2 = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": ui_dir.to_str().unwrap(),
                    "external_ui_download_url": format!("http://{zip_addr2}/ui.zip")
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api2 = ClashApi::from_config(&cfg2, Registry::default())
            .unwrap()
            .unwrap();
        let (api_addr2, api_handle2) = api2.clone().spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), api2.wait_external_ui_ready())
            .await
            .unwrap();
        assert_eq!(
            hits2.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "populated external_ui must not trigger re-download"
        );
        let (st2, _, body2) = http_get_local(api_addr2, "/ui/index.html").await;
        assert_eq!(st2, 200);
        assert_eq!(body2, b"<html><body>hello clash ui</body></html>");
        api_handle2.abort();
        zip_srv2.abort();

        // 3. Existing EMPTY external_ui directory DOES download (flat Stored zip).
        let empty_ui_dir = base.join("ui-empty");
        std::fs::create_dir_all(&empty_ui_dir).unwrap();
        let flat_zip = build_test_zip(&[TestZipEntry {
            name: "index.html",
            data: b"<h1>flat ui</h1>",
            deflate: false,
            unix_symlink: false,
            spoof_uncomp_size: None,
        }]);
        let (zip_addr3, hits3, zip_srv3) =
            spawn_loopback_http_server(flat_zip, "200 OK", None).await;
        let cfg3 = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": empty_ui_dir.to_str().unwrap(),
                    "external_ui_download_url": format!("http://{zip_addr3}/flat.zip")
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api3 = ClashApi::from_config(&cfg3, Registry::default())
            .unwrap()
            .unwrap();
        let (api_addr3, api_handle3) = api3.clone().spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), api3.wait_external_ui_ready())
            .await
            .unwrap();
        assert_eq!(hits3.load(std::sync::atomic::Ordering::SeqCst), 1);
        let (st3, _, body3) = http_get_local(api_addr3, "/ui/").await;
        assert_eq!(st3, 200);
        assert_eq!(body3, b"<h1>flat ui</h1>");
        api_handle3.abort();
        zip_srv3.abort();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn external_ui_download_failure_does_not_block_startup() {
        let base = std::env::temp_dir().join(format!(
            "sb-ui-fail-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. HTTP 500 from server: logs error, Clash API still serves /version.
        let (err_addr, _, err_srv) =
            spawn_loopback_http_server(b"boom".to_vec(), "500 Internal Server Error", None).await;
        let ui_dir = base.join("ui-500");
        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": ui_dir.to_str().unwrap(),
                    "external_ui_download_url": format!("http://{err_addr}/ui.zip")
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api = ClashApi::from_config(&cfg, Registry::default())
            .unwrap()
            .unwrap();
        let (api_addr, handle) = api.clone().spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), api.wait_external_ui_ready())
            .await
            .unwrap();
        let (st_ver, _, _) = http_get_local(api_addr, "/version").await;
        assert_eq!(st_ver, 200, "download failure must not break Clash API");
        let (st_ui, _, _) = http_get_local(api_addr, "/ui/").await;
        assert_eq!(st_ui, 404);
        assert!(!ui_dir.exists());
        handle.abort();
        err_srv.abort();

        // 2. Unreachable loopback port (connection refused): still does not crash.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let ui_dir2 = base.join("ui-refused");
        let cfg2 = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": ui_dir2.to_str().unwrap(),
                    "external_ui_download_url": format!("http://{dead_addr}/ui.zip")
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api2 = ClashApi::from_config(&cfg2, Registry::default())
            .unwrap()
            .unwrap();
        let (api_addr2, handle2) = api2.clone().spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), api2.wait_external_ui_ready())
            .await
            .unwrap();
        let (st_ver2, _, _) = http_get_local(api_addr2, "/version").await;
        assert_eq!(st_ver2, 200);
        handle2.abort();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn external_ui_zip_slip_and_zip_bomb_rejected() {
        let base = std::env::temp_dir().join(format!(
            "sb-ui-sec-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        // Zip slip cases (parent traversal, nested traversal, absolute path, backslash, symlink).
        for (label, name, symlink) in [
            ("dotdot", "../escaped.txt", false),
            ("nested-dotdot", "dir/../../escaped.txt", false),
            ("absolute", "/tmp/escaped.txt", false),
            ("backslash", "..\\escaped.txt", false),
            ("symlink", "evil-link", true),
        ] {
            let zip = build_test_zip(&[TestZipEntry {
                name,
                data: b"pwned",
                deflate: false,
                unix_symlink: symlink,
                spoof_uncomp_size: None,
            }]);
            let target = base.join(format!("target-{label}"));
            let err = extract_zip_to_dir(&zip, &target)
                .err()
                .unwrap_or_else(|| panic!("zip slip '{label}' must fail"))
                .to_string();
            assert!(
                err.contains("zip slip"),
                "expected zip slip error for '{label}', got: {err}"
            );
            assert!(!base.join("escaped.txt").exists());
            assert!(!target.exists());
        }

        // Zip bomb: entry count exceeds limit.
        let many_names: Vec<String> = (0..=MAX_UI_ZIP_ENTRIES)
            .map(|i| format!("f{i}.txt"))
            .collect();
        let many_entries: Vec<TestZipEntry<'_>> = many_names
            .iter()
            .map(|n| TestZipEntry {
                name: n.as_str(),
                data: b"a",
                deflate: false,
                unix_symlink: false,
                spoof_uncomp_size: None,
            })
            .collect();
        let many_zip = build_test_zip(&many_entries);
        let err = extract_zip_to_dir(&many_zip, &base.join("many"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("zip bomb"), "expected zip bomb error: {err}");

        // Zip bomb: deflate stream expands beyond limit even with spoofed small header size.
        let bomb_payload = vec![0u8; 128 * 1024];
        let bomb_zip = build_test_zip(&[TestZipEntry {
            name: "bomb.bin",
            data: &bomb_payload,
            deflate: true,
            unix_symlink: false,
            spoof_uncomp_size: Some(16),
        }]);
        let target_bomb = base.join("bomb");
        let err = extract_zip_to_dir_with_limits(&bomb_zip, &target_bomb, 64, 4096, 4096)
            .unwrap_err()
            .to_string();
        assert!(err.contains("zip bomb"), "expected zip bomb error: {err}");
        assert!(!target_bomb.exists());

        // Invalid external_ui_download_url loud-fails at parse_and_validate.
        for bad in [
            "ftp://example.com/ui.zip",
            "not-a-url",
            "http://127.0.0.1/has space.zip",
            "http://127.0.0.1/a\r\nX: 1",
        ] {
            let err = parse_and_validate(&json!({ "external_ui_download_url": bad }))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("external_ui_download_url"),
                "expected field name for '{bad}', got: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn serve_ui_enforces_size_limit_toctou_bound_and_concurrency_limit() {
        let base = std::env::temp_dir().join(format!(
            "sb-ui-bounds-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        let ok_file = base.join("ok.txt");
        std::fs::write(&ok_file, vec![b'a'; 64]).unwrap();

        let over_small = base.join("over-small.txt");
        std::fs::write(&over_small, vec![b'b'; 65]).unwrap();

        // Sparse file strictly larger than MAX_UI_SINGLE_FILE_BYTES (metadata fast-reject).
        let sparse_huge = base.join("huge.bin");
        let f = std::fs::File::create(&sparse_huge).unwrap();
        f.set_len(MAX_UI_SINGLE_FILE_BYTES as u64 + 1).unwrap();
        drop(f);

        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": base.to_str().unwrap()
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api = ClashApi::from_config(&cfg, Registry::default())
            .unwrap()
            .unwrap();

        // Exact limit succeeds and holds permit until response is dropped.
        let resp_ok = api.serve_ui_with_limits("/ui/ok.txt", 64, MAX_UI_CONCURRENT_READS);
        assert_eq!(resp_ok.status, 200);
        assert_eq!(resp_ok.body.as_deref(), Some([b'a'; 64].as_slice()));
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );
        drop(resp_ok);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        // Exceeding injected limit is rejected with 413 and releases permit immediately.
        let resp_small_over =
            api.serve_ui_with_limits("/ui/over-small.txt", 64, MAX_UI_CONCURRENT_READS);
        assert_eq!(resp_small_over.status, 413);
        let msg = String::from_utf8(resp_small_over.body.unwrap_or_default()).unwrap();
        assert!(msg.contains("64 bytes"), "unexpected 413 body: {msg}");
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        // Exceeding production MAX_UI_SINGLE_FILE_BYTES (32MiB) via sparse file is rejected with 413.
        let resp_huge = api.serve_ui("/ui/huge.bin");
        assert_eq!(resp_huge.status, 413);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        // Bounded reader guards against TOCTOU file growth beyond max_bytes (take(max + 1)).
        let growing = vec![b'x'; 80];
        let toctou_err = read_bounded_reader(growing.as_slice(), 64, 16);
        assert!(matches!(
            toctou_err,
            Err(UiReadError::TooLarge { max_bytes: 64 })
        ));
        let exact_reader = read_bounded_reader(&growing[..64], 64, 16).unwrap();
        assert_eq!(exact_reader.len(), 64);

        // Concurrency limit: saturating permits returns 503, dropping one restores 200,
        // and the returned response continues holding the permit until dropped.
        let p1 = UiReadPermit::try_acquire(&api.ui_inflight_reads, 2).expect("permit 1");
        let p2 = UiReadPermit::try_acquire(&api.ui_inflight_reads, 2).expect("permit 2");
        assert!(UiReadPermit::try_acquire(&api.ui_inflight_reads, 2).is_none());
        let resp_busy = api.serve_ui_with_limits("/ui/ok.txt", 64, 2);
        assert_eq!(resp_busy.status, 503);
        drop(p2);
        let resp_after_release = api.serve_ui_with_limits("/ui/ok.txt", 64, 2);
        assert_eq!(resp_after_release.status, 200);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            2
        );
        drop(resp_after_release);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );
        drop(p1);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ui_read_permit_held_until_response_drop_and_caps_at_max_concurrent() {
        let base = std::env::temp_dir().join(format!(
            "singbox-ui-permit-hold-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("app.js"), b"console.log('ok');").unwrap();

        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": base.to_str().unwrap()
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api = ClashApi::from_config(&cfg, Registry::default())
            .unwrap()
            .unwrap();

        // 1. After serve_ui returns, the permit remains held until the response is dropped.
        let single = api.serve_ui("/ui/app.js");
        assert_eq!(single.status, 200);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            1
        );
        drop(single);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        // 2. Holding MAX_UI_CONCURRENT_READS (8) live responses causes the 9th request to get 503.
        let mut held = Vec::with_capacity(MAX_UI_CONCURRENT_READS);
        for expected in 1..=MAX_UI_CONCURRENT_READS {
            let resp = api.serve_ui("/ui/app.js");
            assert_eq!(resp.status, 200);
            assert_eq!(
                api.ui_inflight_reads
                    .load(std::sync::atomic::Ordering::Acquire),
                expected
            );
            held.push(resp);
        }
        assert_eq!(held.len(), 8);

        let ninth = api.serve_ui("/ui/app.js");
        assert_eq!(ninth.status, 503);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            MAX_UI_CONCURRENT_READS
        );
        drop(ninth);

        // 3. Dropping one held response frees a slot for the next request; dropping all returns to 0.
        held.pop();
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            MAX_UI_CONCURRENT_READS - 1
        );
        let recovered = api.serve_ui("/ui/app.js");
        assert_eq!(recovered.status, 200);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            MAX_UI_CONCURRENT_READS
        );

        drop(recovered);
        drop(held);
        assert_eq!(
            api.ui_inflight_reads
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn private_ui_tmp_dir_uses_random_name_0700_and_never_follows_preexisting_paths() {
        let base = std::env::temp_dir().join(format!(
            "sb-ui-tmp-sec-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. Default helper creates distinct random 0700 non-symlink dirs and cleans up on drop.
        let g1 = create_private_ui_tmp_dir(&base, "ui").unwrap();
        let g2 = create_private_ui_tmp_dir(&base, "ui").unwrap();
        assert_ne!(g1.0, g2.0);
        let name1 = g1.0.file_name().unwrap().to_str().unwrap();
        assert!(name1.starts_with(".ui.tmp-"));
        assert_eq!(name1.len(), ".ui.tmp-".len() + 32);
        let meta1 = std::fs::symlink_metadata(&g1.0).unwrap();
        assert!(meta1.is_dir() && !meta1.file_type().is_symlink());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(meta1.permissions().mode() & 0o777, 0o700);
        }
        let p1 = g1.0.clone();
        let p2 = g2.0.clone();
        drop(g1);
        drop(g2);
        assert!(!p1.exists());
        assert!(!p2.exists());

        // 2. Pre-existing directory and pre-existing symlinks (live & dangling) are never
        //    followed: creation retries on AlreadyExists and fails when all attempts collide.
        let existing_dir = base.join(".ui.tmp-existing-dir");
        std::fs::create_dir(&existing_dir).unwrap();
        let sentinel = existing_dir.join("keep.txt");
        std::fs::write(&sentinel, b"untouched").unwrap();

        let err =
            create_private_ui_tmp_dir_with_namer(&base, 2, |_| ".ui.tmp-existing-dir".to_string())
                .err()
                .expect("must reject pre-existing directory")
                .to_string();
        assert!(
            err.contains("failed to create unique external_ui temp dir"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt as _};

            let decoy_target = base.join("decoy-target");
            std::fs::create_dir(&decoy_target).unwrap();
            std::fs::set_permissions(&decoy_target, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let live_link = base.join(".ui.tmp-live-symlink");
            symlink(&decoy_target, &live_link).unwrap();

            let dangling_target = base.join("dangling-target");
            let dangling_link = base.join(".ui.tmp-dangling-symlink");
            symlink(&dangling_target, &dangling_link).unwrap();

            // Colliding solely with live symlink must fail and leave decoy target untouched.
            assert!(create_private_ui_tmp_dir_with_namer(&base, 2, |_| {
                ".ui.tmp-live-symlink".to_string()
            })
            .is_err());
            assert_eq!(
                std::fs::metadata(&decoy_target)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
            assert!(std::fs::symlink_metadata(&live_link)
                .unwrap()
                .file_type()
                .is_symlink());

            // Colliding solely with dangling symlink must fail and NOT create its target.
            assert!(create_private_ui_tmp_dir_with_namer(&base, 2, |_| {
                ".ui.tmp-dangling-symlink".to_string()
            })
            .is_err());
            assert!(!dangling_target.exists());

            // Retries past pre-existing symlink + dir and succeeds on fresh candidate.
            let candidates = [
                ".ui.tmp-live-symlink",
                ".ui.tmp-dangling-symlink",
                ".ui.tmp-existing-dir",
                ".ui.tmp-fresh-ok",
            ];
            let guard = create_private_ui_tmp_dir_with_namer(&base, candidates.len(), |i| {
                candidates[i].to_string()
            })
            .unwrap();
            let fresh_path = guard.0.clone();
            assert_eq!(fresh_path, base.join(".ui.tmp-fresh-ok"));
            let fresh_meta = std::fs::symlink_metadata(&fresh_path).unwrap();
            assert!(fresh_meta.is_dir() && !fresh_meta.file_type().is_symlink());
            assert_eq!(fresh_meta.permissions().mode() & 0o777, 0o700);
            drop(guard);
            assert!(!fresh_path.exists());
            // Pre-existing entries remain intact.
            assert!(live_link.symlink_metadata().is_ok());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn cache_flush_ignores_preexisting_tmp_symlink_and_writes_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let base = std::env::temp_dir().join(format!(
            "sb-cache-flush-sec-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();

        let victim = base.join("victim.txt");
        let victim_bytes = b"victim-content-must-stay-intact";
        std::fs::write(&victim, victim_bytes).unwrap();

        let cache_path = base.join("cache.db");
        let fixed_tmp_link = base.join("cache.db.tmp");
        symlink(&victim, &fixed_tmp_link).unwrap();

        let cache_path_s = cache_path.to_string_lossy().to_string();
        let store = CacheStore::open(&cache_path_s, "sec-ns").unwrap();
        store.set_mode("global").unwrap();
        store.flush().unwrap();

        // Pre-existing `<cache>.tmp` symlink must not be followed or deleted; victim is intact.
        assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
        assert!(std::fs::symlink_metadata(&fixed_tmp_link)
            .unwrap()
            .file_type()
            .is_symlink());

        // Cache file itself is written with mode 0600 and reloads cleanly.
        let cache_meta = std::fs::symlink_metadata(&cache_path).unwrap();
        assert!(cache_meta.is_file() && !cache_meta.file_type().is_symlink());
        assert_eq!(cache_meta.permissions().mode() & 0o777, 0o600);

        let reopened = CacheStore::open(&cache_path_s, "sec-ns").unwrap();
        assert_eq!(reopened.namespace().mode.as_deref(), Some("global"));

        // No stray `.tmp-*` temp files left behind.
        let leftover_random_tmp = std::fs::read_dir(&base).unwrap().any(|entry| {
            entry
                .ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|n| n.starts_with("cache.db.tmp-"))
        });
        assert!(!leftover_random_tmp, "random temp file must be cleaned up");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn serve_ui_rejects_outside_symlink_but_serves_inside_symlink() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "sb-ui-symlink-sec-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let ui_root = base.join("ui");
        let outside = base.join("outside");
        std::fs::create_dir_all(&ui_root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let secret = b"OUTSIDE_SECRET_CONTENT_DO_NOT_LEAK";
        let outside_file = outside.join("secret.txt");
        std::fs::write(&outside_file, secret).unwrap();

        let inside_file = ui_root.join("real.html");
        std::fs::write(&inside_file, b"<h1>inside ok</h1>").unwrap();

        symlink(&outside_file, ui_root.join("escape.txt")).unwrap();
        symlink(&inside_file, ui_root.join("inside-link.html")).unwrap();
        symlink(Path::new("real.html"), ui_root.join("rel-link.html")).unwrap();

        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "external_ui": ui_root.to_str().unwrap()
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let api = ClashApi::from_config(&cfg, Registry::default())
            .unwrap()
            .unwrap();

        let resp_escape = api.serve_ui("/ui/escape.txt");
        assert_eq!(resp_escape.status, 404);
        let escape_body = String::from_utf8_lossy(resp_escape.body.as_deref().unwrap_or(&[]));
        assert!(!escape_body.contains("OUTSIDE_SECRET_CONTENT_DO_NOT_LEAK"));

        for path in ["/ui/inside-link.html", "/ui/rel-link.html"] {
            let resp_ok = api.serve_ui(path);
            assert_eq!(resp_ok.status, 200, "inside symlink {path} should serve");
            assert_eq!(
                resp_ok.body.as_deref(),
                Some(b"<h1>inside ok</h1>".as_slice())
            );
            assert_eq!(resp_ok.content_type, Some("text/html; charset=utf-8"));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn open_verified_ui_file_blocks_toctou_symlink_swap() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "sb-ui-toctou-sec-{}-{}",
            std::process::id(),
            UI_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let ui_root = base.join("ui");
        let ui_sub = ui_root.join("sub");
        let outside = base.join("outside");
        std::fs::create_dir_all(&ui_sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let outside_leaf = outside.join("secret.txt");
        std::fs::write(&outside_leaf, b"TOCTOU_OUTSIDE_SECRET_LEAF").unwrap();
        let outside_nested = outside.join("nested.txt");
        std::fs::write(&outside_nested, b"TOCTOU_OUTSIDE_SECRET_NESTED").unwrap();

        let real_leaf = ui_root.join("page.txt");
        std::fs::write(&real_leaf, b"safe-leaf-content").unwrap();
        let real_nested = ui_sub.join("nested.txt");
        std::fs::write(&real_nested, b"safe-nested-content").unwrap();

        let root_c = ui_root.canonicalize().unwrap();
        let leaf_c = real_leaf.canonicalize().unwrap();
        let nested_c = real_nested.canonicalize().unwrap();

        // Legitimate canonical paths open and read cleanly before any swap.
        let ok_leaf = open_verified_ui_file(&root_c, &leaf_c).unwrap();
        assert_eq!(
            read_ui_file_bounded(ok_leaf, 1024).unwrap(),
            b"safe-leaf-content"
        );
        let ok_nested = open_verified_ui_file(&root_c, &nested_c).unwrap();
        assert_eq!(
            read_ui_file_bounded(ok_nested, 1024).unwrap(),
            b"safe-nested-content"
        );

        // 1. Leaf TOCTOU: replace canonical file path with symlink pointing outside root_c.
        std::fs::remove_file(&leaf_c).unwrap();
        symlink(&outside_leaf, &leaf_c).unwrap();
        assert!(
            open_verified_ui_file(&root_c, &leaf_c).is_err(),
            "leaf symlink swap after canonicalize must be rejected"
        );

        // 2. Intermediate-directory TOCTOU: replace canonical subdir with symlink to outside dir.
        std::fs::remove_dir_all(&ui_sub).unwrap();
        symlink(&outside, &ui_sub).unwrap();
        assert!(
            open_verified_ui_file(&root_c, &nested_c).is_err(),
            "intermediate dir symlink swap after canonicalize must be rejected"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
