//! Linux process-owner lookup for route rules (`process_name`, `process_path`,
//! `process_path_regex`).
//!
//! The lookup is self-contained and uses procfs only (approximation vs
//! upstream sing-box's netlink `SOCK_DIAG` lookup):
//!
//! 1. Stream `/proc/net/{tcp,tcp6,udp,udp6}` and collect candidate socket
//!    inodes whose local endpoint matches the connection source (including
//!    IPv4-mapped IPv6 sockets and unconnected UDP `0.0.0.0`/`[::]` sockets).
//! 2. Check a short-TTL bounded `inode -> ProcessInfo` cache before scanning
//!    `/proc/<pid>/fd` (avoids repeated full procfs scans on UDP/TUN flows).
//! 3. On cache miss, scan `/proc/<pid>/fd` (with explicit PID/FD caps) to map
//!    the highest-priority candidate socket inode to its owning PID.
//! 4. Resolve `/proc/<pid>/exe`; `process_path` is the symlink target and
//!    `process_name` is its full basename (`Path::file_name`), NOT
//!    `/proc/<pid>/comm` (which Linux truncates to 15 bytes).
//!
//! Limitations (reported as `None`, never guessed):
//! - Only Linux is implemented. Other platforms log a one-time warning and
//!   return `None`.
//! - The socket must be visible in the current network namespace and the
//!   process file descriptors / `exe` symlink must be readable by the current
//!   user.
//! - Scripts report their interpreter executable, which is what `/proc/<pid>/exe`
//!   points at.

use std::net::SocketAddr;

use crate::core::Addr;

/// Process metadata resolved for a local connection source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Full executable basename (`Path::file_name` of `path`, untruncated).
    pub name: String,
    /// Absolute executable path (target of `/proc/<pid>/exe`).
    pub path: String,
}

impl ProcessInfo {
    fn from_path(path: String) -> Option<Self> {
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())?;
        Some(Self { name, path })
    }
}

/// Find the process owning the local socket described by `network` + `source`.
///
/// `destination`, when it is a socket address, is used only to prefer the
/// exact 4-tuple if several sockets share a source endpoint.
pub fn find_process_info(
    network: &str,
    source: SocketAddr,
    destination: Option<&Addr>,
) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        linux::find_process_info(network, source, destination)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::sync::Once;
        static WARN_ONCE: Once = Once::new();
        WARN_ONCE.call_once(|| {
            tracing::warn!(
                "process lookup is only implemented on Linux; process_name/process_path/process_path_regex rules will not match on this platform"
            );
        });
        let _ = (network, source, destination);
        None
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use super::ProcessInfo;
    use crate::core::Addr;

    const PROC_NET_TCP: &str = "/proc/net/tcp";
    const PROC_NET_TCP6: &str = "/proc/net/tcp6";
    const PROC_NET_UDP: &str = "/proc/net/udp";
    const PROC_NET_UDP6: &str = "/proc/net/udp6";

    /// Short-TTL cache for `socket_inode -> ProcessInfo` so repeated routes
    /// sharing a local socket (e.g. unconnected UDP over TUN or SOCKS5 UDP)
    /// do not re-scan `/proc/*/fd`.
    const INODE_CACHE_TTL: Duration = Duration::from_secs(2);
    const INODE_CACHE_MAX_ENTRIES: usize = 1024;

    /// Safety bounds so pathological procfs tables or huge FD tables cannot
    /// stall routing indefinitely.
    const MAX_PROC_NET_LINES: usize = 262_144;
    const MAX_PROC_PIDS: usize = 16_384;
    const MAX_FDS_PER_PID: usize = 16_384;
    const MAX_TOTAL_FD_CHECKS: usize = 200_000;

    struct CachedProcess {
        info: ProcessInfo,
        inserted_at: Instant,
    }

    static INODE_CACHE: OnceLock<Mutex<HashMap<u64, CachedProcess>>> = OnceLock::new();

    fn cache() -> &'static Mutex<HashMap<u64, CachedProcess>> {
        INODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn lookup_cached_top(candidates: &[(u64, u8)]) -> Option<ProcessInfo> {
        let top_score = candidates.first()?.1;
        let now = Instant::now();
        let guard = match cache().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        for &(inode, score) in candidates {
            if score < top_score {
                break;
            }
            if let Some(entry) = guard.get(&inode) {
                if now.duration_since(entry.inserted_at) < INODE_CACHE_TTL {
                    return Some(entry.info.clone());
                }
            }
        }
        None
    }

    fn insert_cached(inode: u64, info: ProcessInfo) {
        let now = Instant::now();
        let mut guard = match cache().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if guard.len() >= INODE_CACHE_MAX_ENTRIES {
            guard.retain(|_, v| now.duration_since(v.inserted_at) < INODE_CACHE_TTL);
            if guard.len() >= INODE_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            inode,
            CachedProcess {
                info,
                inserted_at: now,
            },
        );
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Endpoint {
        pub(super) ip: IpAddr,
        pub(super) port: u16,
    }

    impl Endpoint {
        fn from_socket(addr: SocketAddr) -> Self {
            Self {
                ip: addr.ip(),
                port: addr.port(),
            }
        }
    }

    #[inline]
    pub(super) fn canonical_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        }
    }

    /// Parse a `/proc/net/*` endpoint `ADDR:PORT` (both hexadecimal).
    ///
    /// The address words are printed with `%08X` from host-order 32-bit words,
    /// so each 4-byte group is byte-swapped on little-endian and unchanged on
    /// big-endian; `to_ne_bytes` handles both.
    pub(super) fn parse_proc_endpoint(field: &str, ipv6: bool) -> Option<Endpoint> {
        let (addr_hex, port_hex) = field.split_once(':')?;
        if port_hex.is_empty()
            || port_hex.len() > 4
            || !port_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        if !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if !ipv6 {
            if addr_hex.len() != 8 {
                return None;
            }
            let word = u32::from_str_radix(addr_hex, 16).ok()?;
            let b = word.to_ne_bytes();
            Some(Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                port,
            })
        } else {
            if addr_hex.len() != 32 {
                return None;
            }
            let mut bytes = [0u8; 16];
            for (i, chunk) in addr_hex.as_bytes().as_chunks::<8>().0.iter().enumerate() {
                let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some(Endpoint {
                ip: IpAddr::V6(Ipv6Addr::from(bytes)),
                port,
            })
        }
    }

    /// Parse a `/proc/<pid>/fd/*` symlink target like `socket:[12345]`.
    pub(super) fn parse_socket_inode(link: &str) -> Option<u64> {
        let inner = link.strip_prefix("socket:[")?.strip_suffix(']')?;
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        inner.parse::<u64>().ok()
    }

    /// Parse a single non-header line from `/proc/net/{tcp,tcp6,udp,udp6}`.
    ///
    /// Score hierarchy:
    /// - 4: exact local IP + exact remote endpoint
    /// - 3: exact local IP (different/unspecified remote)
    /// - 2: UDP wildcard local IP (`0.0.0.0` / `::`) + exact remote endpoint
    /// - 1: UDP wildcard local IP (unconnected UDP socket)
    pub(super) fn parse_proc_line(
        line: &str,
        ipv6: bool,
        is_udp: bool,
        source: Endpoint,
        dest: Option<Endpoint>,
    ) -> Option<(u64, u8)> {
        // `/proc/net/{tcp,tcp6,udp,udp6}` data-row whitespace token layout:
        //   0: sl
        //   1: local_address
        //   2: rem_address
        //   3: st
        //   4: tx_queue:rx_queue (colon-joined single token; header prints two words `tx_queue rx_queue`)
        //   5: tr:tm->when       (colon-joined single token; header prints two words `tr tm->when`)
        //   6: retrnsmt
        //   7: uid
        //   8: timeout
        //   9: inode
        // Because columns 4 and 5 are colon-joined in data rows, `inode` is
        // whitespace token index 9 (not 11 as counting header words naively would suggest).
        let mut cols = line.split_whitespace();
        let _sl = cols.next()?; // 0: sl
        let local_str = cols.next()?; // 1: local_address
        let rem_str = cols.next()?; // 2: rem_address
        let state = cols.next()?; // 3: st
        let _tx_rx_queue = cols.next()?; // 4: tx_queue:rx_queue (colon-joined)
        let _tr_tm_when = cols.next()?; // 5: tr:tm->when (colon-joined)
        let _retrnsmt = cols.next()?; // 6: retrnsmt
        let _uid = cols.next()?; // 7: uid
        let _timeout = cols.next()?; // 8: timeout
        let inode_str = cols.next()?; // 9: inode

        // 0x0A is TCP_LISTEN; a listening socket is never the client owner.
        if !is_udp && state == "0A" {
            return None;
        }
        let local = parse_proc_endpoint(local_str, ipv6)?;
        if local.port != source.port {
            return None;
        }
        let src_ip = canonical_ip(source.ip);
        let loc_ip = canonical_ip(local.ip);
        let exact_ip = loc_ip == src_ip;
        let wildcard_udp = is_udp && local.ip.is_unspecified();
        if !exact_ip && !wildcard_udp {
            return None;
        }
        let inode = inode_str.parse::<u64>().ok()?;
        if inode == 0 {
            return None;
        }
        let exact_remote = match (dest, parse_proc_endpoint(rem_str, ipv6)) {
            (Some(d), Some(remote)) => {
                canonical_ip(d.ip) == canonical_ip(remote.ip) && d.port == remote.port
            }
            _ => false,
        };
        let score = match (exact_ip, exact_remote) {
            (true, true) => 4,
            (true, false) => 3,
            (false, true) => 2,
            (false, false) => 1,
        };
        Some((inode, score))
    }

    /// Pure parser over an entire `/proc/net/*` table string (used by tests and
    /// helper logic).
    #[cfg(test)]
    pub(super) fn parse_proc_table(
        content: &str,
        ipv6: bool,
        is_udp: bool,
        source: Endpoint,
        dest: Option<Endpoint>,
    ) -> Vec<(u64, u8)> {
        let mut out = Vec::new();
        for line in content.lines().skip(1).take(MAX_PROC_NET_LINES) {
            if let Some(hit) = parse_proc_line(line, ipv6, is_udp, source, dest) {
                out.push(hit);
            }
        }
        out
    }

    /// Stream socket candidates from one `/proc/net/*` file without allocating
    /// the whole table into a single string.
    fn candidates_from_table(
        table: &str,
        ipv6: bool,
        is_udp: bool,
        source: Endpoint,
        dest: Option<Endpoint>,
        out: &mut Vec<(u64, u8)>,
    ) {
        let Ok(file) = File::open(table) else {
            return;
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        // Skip header line.
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        for _ in 0..MAX_PROC_NET_LINES {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(hit) = parse_proc_line(&line, ipv6, is_udp, source, dest) {
                        out.push(hit);
                    }
                }
            }
        }
    }

    pub(super) fn rank_candidates(mut scored: Vec<(u64, u8)>) -> Vec<(u64, u8)> {
        // Prefer higher match quality, then lower inode (deterministic).
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut seen = HashSet::new();
        scored
            .into_iter()
            .filter(|(inode, _)| seen.insert(*inode))
            .collect()
    }

    fn proc_candidates(
        is_udp: bool,
        source: SocketAddr,
        destination: Option<&Addr>,
    ) -> Vec<(u64, u8)> {
        let src = Endpoint::from_socket(source);
        let dest = match destination {
            Some(Addr::Socket(sa)) => Some(Endpoint::from_socket(*sa)),
            _ => None,
        };
        let (v4_table, v6_table) = if is_udp {
            (PROC_NET_UDP, PROC_NET_UDP6)
        } else {
            (PROC_NET_TCP, PROC_NET_TCP6)
        };

        let mut scored: Vec<(u64, u8)> = Vec::new();
        match canonical_ip(src.ip) {
            IpAddr::V4(_) => {
                // IPv4 connections can live in the v4 table OR in the v6 table
                // as dual-stack `::ffff:<v4>` (or `[::]` for unconnected UDP).
                candidates_from_table(v4_table, false, is_udp, src, dest, &mut scored);
                candidates_from_table(v6_table, true, is_udp, src, dest, &mut scored);
            }
            IpAddr::V6(_) => {
                candidates_from_table(v6_table, true, is_udp, src, dest, &mut scored);
            }
        }
        rank_candidates(scored)
    }

    fn pid_dirs() -> Vec<u32> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut pids = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if let Ok(pid) = s.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids
    }

    /// Find the process holding the highest-priority candidate inode.
    ///
    /// Returns `(pid, matched_inode)` and exits immediately on hitting rank 0.
    fn find_pid_for_inodes(candidates: &[(u64, u8)]) -> Option<(u32, u64)> {
        if candidates.is_empty() {
            return None;
        }
        let mut best: Option<(usize, u32, u64)> = None;
        let mut total_fd_checks = 0usize;

        for pid in pid_dirs().into_iter().take(MAX_PROC_PIDS) {
            if total_fd_checks >= MAX_TOTAL_FD_CHECKS {
                break;
            }
            let fd_dir = format!("/proc/{pid}/fd");
            let Ok(entries) = fs::read_dir(&fd_dir) else {
                continue;
            };
            for entry in entries.take(MAX_FDS_PER_PID).flatten() {
                total_fd_checks += 1;
                if total_fd_checks > MAX_TOTAL_FD_CHECKS {
                    break;
                }
                let Ok(target) = fs::read_link(entry.path()) else {
                    continue;
                };
                let Some(s) = target.to_str() else {
                    continue;
                };
                let Some(inode) = parse_socket_inode(s) else {
                    continue;
                };
                let Some(rank) = candidates.iter().position(|&(c, _)| c == inode) else {
                    continue;
                };
                if best.is_none_or(|(best_rank, _, _)| rank < best_rank) {
                    best = Some((rank, pid, inode));
                    if rank == 0 {
                        return Some((pid, inode));
                    }
                }
            }
        }
        best.map(|(_, pid, inode)| (pid, inode))
    }

    pub(super) fn find_process_info(
        network: &str,
        source: SocketAddr,
        destination: Option<&Addr>,
    ) -> Option<ProcessInfo> {
        let is_udp = if network.eq_ignore_ascii_case("udp") {
            true
        } else if network.eq_ignore_ascii_case("tcp") {
            false
        } else {
            return None;
        };
        if canonical_ip(source.ip()).is_unspecified() || source.port() == 0 {
            return None;
        }
        let candidates = proc_candidates(is_udp, source, destination);
        if candidates.is_empty() {
            return None;
        }
        if let Some(cached) = lookup_cached_top(&candidates) {
            return Some(cached);
        }
        let (pid, matched_inode) = find_pid_for_inodes(&candidates)?;
        let exe = fs::read_link(Path::new(&format!("/proc/{pid}/exe"))).ok()?;
        let path = exe.to_string_lossy().into_owned();
        let info = ProcessInfo::from_path(path)?;
        insert_cached(matched_inode, info.clone());
        Some(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_endpoint_parses_ipv4_and_ipv6_host_order_words() {
        use super::linux::{canonical_ip, parse_proc_endpoint};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let v4 = parse_proc_endpoint("0100007F:1F90", false).unwrap();
        assert_eq!(v4.ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(v4.port, 8080);

        // ::1 as printed by /proc/net/tcp6.
        let v6 = parse_proc_endpoint("00000000000000000000000001000000:0050", true).unwrap();
        assert_eq!(v6.ip, IpAddr::V6("::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(v6.port, 80);

        // ::ffff:127.0.0.1 as printed by /proc/net/tcp6.
        let mapped = parse_proc_endpoint("0000000000000000FFFF00000100007F:0438", true).unwrap();
        assert_eq!(
            canonical_ip(mapped.ip),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(mapped.port, 1080);

        // Invalid lengths / non-hex / signs are rejected instead of guessing.
        assert!(parse_proc_endpoint("0100007F", false).is_none());
        assert!(parse_proc_endpoint("0100007F:ZZZZ", false).is_none());
        assert!(parse_proc_endpoint("0100007F:+050", false).is_none());
        assert!(parse_proc_endpoint("+100007F:0050", false).is_none());
        assert!(parse_proc_endpoint("0100007F:10000", false).is_none());
        assert!(parse_proc_endpoint("0000:0050", true).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_socket_inode_validates_symlink_target() {
        use super::linux::parse_socket_inode;

        assert_eq!(parse_socket_inode("socket:[123456]"), Some(123456));
        assert_eq!(parse_socket_inode("socket:[0]"), Some(0));
        assert_eq!(parse_socket_inode("pipe:[123456]"), None);
        assert_eq!(parse_socket_inode("anon_inode:[eventfd]"), None);
        assert_eq!(parse_socket_inode("socket:[]"), None);
        assert_eq!(parse_socket_inode("socket:[+123]"), None);
        assert_eq!(parse_socket_inode("socket:[abc]"), None);
        assert_eq!(parse_socket_inode("/dev/null"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_proc_table_tcp_v4_and_v6_scores_and_filters() {
        use super::linux::{parse_proc_table, rank_candidates, Endpoint};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // Synthetic /proc/net/tcp:
        // - line 0: 127.0.0.1:40000 listening (0A) -> must be ignored
        // - line 1: 127.0.0.1:40000 -> 10.0.0.1:443 (timeout 7, inode 111) -> score 3
        //   (non-zero timeout=7 distinct from inode=111 proves index 9 is parsed, not timeout)
        // - line 2: 127.0.0.1:40000 -> 127.0.0.1:1080 (inode 222) -> score 4 (exact 4-tuple)
        // - line 3: 127.0.0.1:40000 -> 127.0.0.1:1080 (inode 0, TIME_WAIT) -> ignored
        // - line 4: 0.0.0.0:40000 -> 0.0.0.0:0 (state 07, inode 333) -> ignored for TCP
        // - line 5: malformed / truncated -> ignored without panic
        let tcp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100 1 0
   1: 0100007F:9C40 0100000A:01BB 01 00000000:00000000 00:00000000 00000000  1000        7 111 1 0
   2: 0100007F:9C40 0100007F:0438 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0
   3: 0100007F:9C40 0100007F:0438 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0
   4: 00000000:9C40 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 333 1 0
   5: truncated line
   6: 0100007F:0438 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 444 1 0
";
        let src = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 40000,
        };
        let dst = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 1080,
        };
        let hits = rank_candidates(parse_proc_table(tcp_table, false, false, src, Some(dst)));
        // Note line 6 (reverse direction: local=1080, remote=40000) must NOT match!
        assert_eq!(hits, vec![(222, 4), (111, 3)]);

        // Synthetic /proc/net/tcp6 with dual-stack IPv4-mapped socket (::ffff:127.0.0.1:40000)
        // and native IPv6 (::1:40000).
        let tcp6_table = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:9C40 0000000000000000FFFF00000100007F:0438 01 00000000:00000000 00:00000000 00000000  1000        0 555 1 0
   1: 00000000000000000000000001000000:9C40 00000000000000000000000001000000:0438 01 00000000:00000000 00:00000000 00000000  1000        0 666 1 0
";
        let hits_v4_in_v6 =
            rank_candidates(parse_proc_table(tcp6_table, true, false, src, Some(dst)));
        assert_eq!(hits_v4_in_v6, vec![(555, 4)]);

        let src_v6 = Endpoint {
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 40000,
        };
        let dst_v6 = Endpoint {
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 1080,
        };
        let hits_v6 = rank_candidates(parse_proc_table(
            tcp6_table,
            true,
            false,
            src_v6,
            Some(dst_v6),
        ));
        assert_eq!(hits_v6, vec![(666, 4)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_proc_table_udp_supports_unconnected_wildcard_with_lower_score() {
        use super::linux::{parse_proc_table, rank_candidates, Endpoint};
        use std::net::{IpAddr, Ipv4Addr};

        // - line 0: 0.0.0.0:53000 unconnected (state 07, inode 700) -> score 1
        // - line 1: 127.0.0.1:53000 bound (state 07, inode 701) -> score 3
        // - line 2: 192.168.1.9:53000 different specific IP (inode 702) -> ignored
        let udp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:CF08 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 700 2 0 0
   1: 0100007F:CF08 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 701 2 0 0
   2: 0901A8C0:CF08 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 702 2 0 0
";
        let src = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 53000,
        };
        let hits = rank_candidates(parse_proc_table(udp_table, false, true, src, None));
        assert_eq!(hits, vec![(701, 3), (700, 1)]);

        // Dual-stack unconnected UDP6 socket bound to [::]:53000 handles IPv4 traffic.
        let udp6_table = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:CF08 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 800 2 0 0
";
        let hits6 = rank_candidates(parse_proc_table(udp6_table, true, true, src, None));
        assert_eq!(hits6, vec![(800, 1)]);
    }

    #[test]
    fn process_name_is_full_executable_basename_not_comm_truncated() {
        let info = ProcessInfo::from_path("/usr/bin/curl".to_string()).unwrap();
        assert_eq!(info.name, "curl");
        assert_eq!(info.path, "/usr/bin/curl");

        // Names longer than Linux TASK_COMM_LEN-1 (15 bytes) must stay intact.
        let long =
            ProcessInfo::from_path("/opt/apps/very-long-browser-executable-name".to_string())
                .unwrap();
        assert_eq!(long.name, "very-long-browser-executable-name");
        assert!(long.name.len() > 15);

        assert!(ProcessInfo::from_path("/".to_string()).is_none());
        assert!(ProcessInfo::from_path(String::new()).is_none());
    }

    #[test]
    fn find_process_rejects_unspecified_or_unknown_network() {
        let unspec: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        assert!(find_process_info("tcp", unspec, None).is_none());
        let zero_port: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(find_process_info("tcp", zero_port, None).is_none());
        let valid: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        assert!(find_process_info("icmp", valid, None).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_tcp_and_unconnected_udp_resolve_current_process() {
        use std::net::{TcpListener, TcpStream, UdpSocket};

        let expected_path = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .into_owned();
        let expected_name = std::path::Path::new(&expected_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // 1. Real loopback TCP connection: client local endpoint -> current test binary.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback tcp");
        let server_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(server_addr).expect("connect loopback tcp");
        let (_accepted, peer_seen_by_server) = listener.accept().expect("accept loopback tcp");
        assert_eq!(peer_seen_by_server, client.local_addr().unwrap());

        let tcp_info =
            find_process_info("tcp", peer_seen_by_server, Some(&Addr::Socket(server_addr)))
                .expect("should resolve current process for loopback TCP socket");
        assert_eq!(tcp_info.path, expected_path);
        assert_eq!(tcp_info.name, expected_name);

        // Second lookup should return the same result (exercising inode cache).
        let tcp_info_cached =
            find_process_info("tcp", peer_seen_by_server, Some(&Addr::Socket(server_addr)))
                .expect("cached lookup should succeed");
        assert_eq!(tcp_info_cached, tcp_info);

        // 2. Real unconnected UDP socket bound to 0.0.0.0:0 (wildcard local IP).
        let udp = UdpSocket::bind("0.0.0.0:0").expect("bind wildcard udp");
        let udp_port = udp.local_addr().unwrap().port();
        let udp_src: SocketAddr = format!("127.0.0.1:{udp_port}").parse().unwrap();
        let udp_info = find_process_info("udp", udp_src, None)
            .expect("should resolve current process for wildcard UDP socket");
        assert_eq!(udp_info.path, expected_path);
        assert_eq!(udp_info.name, expected_name);
    }
}
