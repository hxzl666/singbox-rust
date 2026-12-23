/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Scanner scheduling, rating/scoring semantics, candidate-space walking,
 * cache lifetime, and CDN edge-set behavior are derived via clean-room
 * reimplementation from `hiddify-sing-box` (GPL-3.0), specifically
 * `option/h_psiphon_scanner.go`, `protocol/psiphon/h_scanner.go`,
 * `protocol/psiphon/h_cdn_edges.go`, `protocol/psiphon/h_search.go`,
 * `hiddify/edgescan/{scanner,score,search}.go`, and
 * `hiddify/rating/rating.go`.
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

//! CDN domain-fronting edge scanner modeled after Hiddify's Psiphon scanner.
//!
//! # Implementation Status
//!
//! - **Real implementation**:
//!   - IPv4 CIDR parser, public-unicast IP filter, and memory-efficient seeded
//!     coprime candidate walker (walks large ranges like `/16` without
//!     materializing every IP).
//!   - Candidate generation & strict deduplication across user CIDRs or
//!     built-in CDN sets, DNS seeds (filtering `.redirect` names and private
//!     IPs), empty-SNI + configured-SNI pairing, exclusion lists, and
//!     round-robin CDN-set interleaving.
//!   - Batched [`ScanPlan`] splitting and deep-search timeout rules
//!     (`search_limit`).
//!   - Bounded-concurrency `std::thread` scan scheduler over an injectable
//!     [`EdgeProbe`] trait with per-probe timeout check, `max_rtt` threshold,
//!     external [`CancelToken`], per-CDN `candidates_per_cdn` / `enough` early
//!     stop, `stable_score` fast exit, and zero-answer failure suppression.
//!   - Per-network rating & scoring book matching Hiddify's `rating` policy
//!     (`-10..=10`, `doubling = 2.5`, `failure_gap = 1h`, `recent_window = 7d`,
//!     `recent_score_floor = -5`), plus both Hiddify score-then-RTT and
//!     composite latency/success-rate sorting.
//!   - Result cache with per-network isolation, capacity eviction (`128`
//!     records/network), and configurable TTL expiration (`30d` default).
//!   - `FrontingOverride` builder grouping top answering edges per CDN set and
//!     SNI for Psiphon tunnel-core injection.
//! - **Stub / Unverified**:
//!   - [`TlsEdgeProbeStub`]: real TLS/uTLS ClientHello handshake probe over
//!     live TCP sockets is intentionally unimplemented and marked unverified.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Upstream Hiddify scanner & rating constants (provenance in PARAMS.md)
// ---------------------------------------------------------------------------

/// Default HTTPS port probed on CDN fronting edges.
/// Source: `protocol/psiphon/h_scanner.go:36`.
pub const DEFAULT_CDN_PORT: u16 = 443;

/// Default maximum accepted handshake RTT (2s).
/// Source: `option/h_psiphon_scanner.go:25`, `protocol/psiphon/h_scanner.go:40`.
pub const DEFAULT_MAX_RTT: Duration = Duration::from_secs(2);

/// Default per-probe handshake timeout (3s).
/// Source: `option/h_psiphon_scanner.go:27`, `protocol/psiphon/h_scanner.go:41`.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Default maximum edges probed per scan round/batch (256).
/// Source: `option/h_psiphon_scanner.go:29`, `protocol/psiphon/h_scanner.go:42`.
pub const DEFAULT_SCAN_COUNT: usize = 256;

/// Default desktop concurrency (48); mobile default is 16.
/// Source: `option/h_psiphon_scanner.go:31`, `protocol/psiphon/h_scanner.go:43`.
pub const DEFAULT_CONCURRENCY_DESKTOP: usize = 48;
pub const DEFAULT_CONCURRENCY_MOBILE: usize = 16;

/// Default answering edges retained per CDN set (2).
/// Source: `option/h_psiphon_scanner.go:37`, `protocol/psiphon/h_scanner.go:35`.
pub const DEFAULT_CANDIDATES_PER_CDN: usize = 2;

/// Default search timeout before offering deep search (60s) and threshold above
/// which a configured search starts in deep mode (180s).
/// Source: `hiddify/edgescan/search.go:15-22`.
pub const DEFAULT_SEARCH_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEEP_SEARCH_ABOVE: Duration = Duration::from_secs(180);
pub const MIN_ROUND_INTERVAL: Duration = Duration::from_secs(5);

/// Hiddify rating bounds and policy constants.
/// Source: `hiddify/rating/rating.go:33-38`, `hiddify/edgescan/score.go:20-35`,
/// `hiddify/edgescan/scanner.go:40-44`.
pub const SCORE_MIN: i32 = -10;
pub const SCORE_MAX: i32 = 10;
pub const SCORE_DOUBLING: f64 = 2.5;
pub const STABLE_SCORE: i32 = 3;
pub const RECENT_SCORE_FLOOR: i32 = -5;
pub const RECENT_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
pub const FAILURE_PERIOD: Duration = Duration::from_secs(3600);
pub const MAX_RECORDS_PER_NETWORK: usize = 128;
pub const DEFAULT_CACHE_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);

/// Name of the multi-CDN curated set that yields precedence to specific CDN sets.
/// Source: `protocol/psiphon/h_scanner.go:360`.
pub const CURATED_SET_NAME: &str = "curated-fronting";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerError {
    InvalidCidr(String),
    InvalidTargetKey(String),
    InvalidConfig(String),
    NoCandidates,
    Cancelled,
}

impl fmt::Display for ScannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScannerError::InvalidCidr(s) => write!(f, "invalid IPv4 CIDR `{s}`"),
            ScannerError::InvalidTargetKey(s) => write!(f, "invalid target key `{s}`"),
            ScannerError::InvalidConfig(s) => write!(f, "invalid scanner config: {s}"),
            ScannerError::NoCandidates => write!(f, "no CDN edge candidates to scan"),
            ScannerError::Cancelled => write!(f, "CDN edge scan cancelled"),
        }
    }
}

impl std::error::Error for ScannerError {}

/// Error returned by an [`EdgeProbe`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    Timeout,
    Cancelled,
    ConnectionRefused(String),
    TlsHandshakeFailed(String),
    NetworkUnreachable(String),
    UnimplementedStub(&'static str),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeError::Timeout => write!(f, "probe timed out"),
            ProbeError::Cancelled => write!(f, "probe cancelled"),
            ProbeError::ConnectionRefused(m) => write!(f, "connection refused: {m}"),
            ProbeError::TlsHandshakeFailed(m) => write!(f, "TLS handshake failed: {m}"),
            ProbeError::NetworkUnreachable(m) => write!(f, "network unreachable: {m}"),
            ProbeError::UnimplementedStub(m) => write!(f, "unimplemented probe stub: {m}"),
        }
    }
}

impl std::error::Error for ProbeError {}

// ---------------------------------------------------------------------------
// IPv4 CIDR parsing, filtering, and seeded candidate walking
// ---------------------------------------------------------------------------

/// IPv4 CIDR prefix (`a.b.c.d/len`).
/// Note: Psiphon's fronting scanner operates over IPv4 only (`option/h_psiphon_scanner.go:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn parse(s: &str) -> Result<Self, ScannerError> {
        let (ip_str, len_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| ScannerError::InvalidCidr(s.to_string()))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| ScannerError::InvalidCidr(s.to_string()))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| ScannerError::InvalidCidr(s.to_string()))?;
        if prefix_len > 32 {
            return Err(ScannerError::InvalidCidr(s.to_string()));
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            prefix_len,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn host_count(&self) -> u64 {
        1u64 << (32 - self.prefix_len)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - self.prefix_len)
        };
        (u32::from(ip) & mask) == self.network
    }

    pub fn nth_ip(&self, index: u64) -> Option<Ipv4Addr> {
        if index >= self.host_count() {
            return None;
        }
        Some(Ipv4Addr::from(self.network.wrapping_add(index as u32)))
    }
}

/// Returns `true` for globally routable public IPv4 unicast addresses
/// (rejecting private RFC1918, loopback, link-local, multicast, broadcast,
/// unspecified, and CGNAT `100.64.0.0/10`), matching Hiddify's seed filter
/// against poisoned DNS answers (`protocol/psiphon/h_scanner.go:126`).
pub fn is_public_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || is_cgnat
        || o[0] == 0 // 0.0.0.0/8
        || o[0] >= 240 // 240.0.0.0/4
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)) // 203.0.113.0/24
}

/// Deterministic coprime stride permutation over `0..size` so large CIDRs
/// (e.g. `/16`) can be walked without materializing all addresses.
#[derive(Debug, Clone)]
struct SeededRangeWalk {
    size: u64,
    start: u64,
    stride: u64,
    step: u64,
}

impl SeededRangeWalk {
    fn new(size: u64, seed: u64) -> Self {
        if size <= 1 {
            return Self {
                size,
                start: 0,
                stride: 1,
                step: 0,
            };
        }
        let start = seed % size;
        // Since CIDR host_count is always a power of 2, any odd stride is coprime
        // with `size`, guaranteeing a full-period permutation with zero repeats.
        let mut stride = ((seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1)) | 1) % size;
        if stride == 0 {
            stride = 1;
        }
        while gcd(stride, size) != 1 {
            stride = (stride + 1) % size;
            if stride == 0 {
                stride = 1;
            }
        }
        Self {
            size,
            start,
            stride,
            step: 0,
        }
    }

    fn next_index(&mut self) -> Option<u64> {
        if self.step >= self.size {
            return None;
        }
        let idx = (self.start + self.step.wrapping_mul(self.stride) % self.size) % self.size;
        self.step += 1;
        Some(idx)
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

// ---------------------------------------------------------------------------
// CDN Edge Sets & Targets
// ---------------------------------------------------------------------------

/// Named CDN fronting set pairing IPv4 CIDR ranges with SNI server names and
/// fronting-domain match patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnEdgeSet {
    pub name: String,
    pub cidrs: Vec<Ipv4Cidr>,
    pub server_names: Vec<String>,
    pub fronting_domain_patterns: Vec<String>,
}

/// Compact built-in representative CDN edge sets (clean-room subset of the CDN
/// families referenced in `protocol/psiphon/h_scanner.go:346-356` and
/// `protocol/psiphon/h_cdn_edges.go`). Callers can also supply custom sets or
/// user CIDRs.
pub fn builtin_cdn_sets() -> Vec<CdnEdgeSet> {
    let parse_all = |list: &[&str]| -> Vec<Ipv4Cidr> {
        list.iter()
            .map(|c| Ipv4Cidr::parse(c).expect("valid builtin CIDR"))
            .collect()
    };
    vec![
        CdnEdgeSet {
            name: "fastly".to_string(),
            cidrs: parse_all(&["151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17"]),
            server_names: vec![
                "www.fastly.com".to_string(),
                "prod.global.ssl.fastly.net".to_string(),
                "github.com".to_string(),
            ],
            fronting_domain_patterns: vec!["fastly".to_string()],
        },
        CdnEdgeSet {
            name: "psiphon-akamai".to_string(),
            cidrs: parse_all(&["23.215.0.0/24", "104.97.85.0/24"]),
            server_names: vec![
                "www.akamai.com".to_string(),
                "a.akamaihd.net".to_string(),
                "a.akamaized.net".to_string(),
            ],
            fronting_domain_patterns: vec![
                "akamai".to_string(),
                r"edgekey\.net$".to_string(),
                r"edgesuite\.net$".to_string(),
            ],
        },
        CdnEdgeSet {
            name: "psiphon-bunny".to_string(),
            cidrs: parse_all(&["103.60.15.162/32", "109.248.43.103/32"]),
            server_names: vec!["b-cdn.net".to_string()],
            fronting_domain_patterns: vec![r"b-cdn\.net$".to_string(), "bunny".to_string()],
        },
        CdnEdgeSet {
            name: "cloudflare".to_string(),
            cidrs: parse_all(&["104.16.0.0/20", "172.64.0.0/20"]),
            server_names: vec!["www.cloudflare.com".to_string()],
            fronting_domain_patterns: vec!["cloudflare".to_string()],
        },
        CdnEdgeSet {
            name: "cloudfront".to_string(),
            cidrs: parse_all(&["13.32.0.0/16", "54.192.0.0/16"]),
            server_names: vec!["d111111abcdef8.cloudfront.net".to_string()],
            fronting_domain_patterns: vec![r"cloudfront\.net$".to_string()],
        },
    ]
}

/// Match `set_name` against user-selected set filters, ignoring case and an
/// optional `"built-in-"` prefix (`protocol/psiphon/h_scanner.go:230-241`).
pub fn is_set_selected(selected: &[String], set_name: &str) -> bool {
    if selected.is_empty() {
        return true;
    }
    selected.iter().any(|wanted| {
        let norm = wanted.trim().to_ascii_lowercase();
        let stripped = norm.strip_prefix("built-in-").unwrap_or(&norm);
        stripped == set_name.to_ascii_lowercase()
    })
}

/// Resolve the owning CDN set of `ip` (preferring specific sets over
/// [`CURATED_SET_NAME`], matching `protocol/psiphon/h_scanner.go:363-377`).
pub fn find_edge_set(ip: Ipv4Addr, sets: &[CdnEdgeSet]) -> Option<String> {
    let mut fallback = None;
    for set in sets {
        if set.cidrs.iter().any(|c| c.contains(ip)) {
            if set.name != CURATED_SET_NAME {
                return Some(set.name.clone());
            }
            fallback = Some(set.name.clone());
        }
    }
    fallback
}

/// A single CDN edge probe target: IPv4:port + optional TLS SNI + owning CDN set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EdgeTarget {
    pub addr: SocketAddr,
    pub server_name: Option<String>,
    pub cdn_set: String,
}

impl EdgeTarget {
    pub fn new(ip: Ipv4Addr, port: u16, server_name: Option<String>, cdn_set: impl Into<String>) -> Self {
        let server_name = server_name.filter(|s| !s.is_empty());
        Self {
            addr: SocketAddr::V4(SocketAddrV4::new(ip, port)),
            server_name,
            cdn_set: cdn_set.into(),
        }
    }

    /// Canonical cache key (`"ip:port"` or `"ip:port|sni"`), matching
    /// `hiddify/edgescan/scanner.go:55-68`.
    pub fn canonical_key(&self) -> String {
        match &self.server_name {
            Some(sni) if !sni.is_empty() => format!("{}|{}", self.addr, sni),
            _ => self.addr.to_string(),
        }
    }

    /// Parse a canonical key back into `(SocketAddr, Option<String>)`.
    pub fn parse_key(key: &str) -> Result<(SocketAddr, Option<String>), ScannerError> {
        let (addr_str, sni) = match key.split_once('|') {
            Some((a, s)) if !s.is_empty() => (a, Some(s.to_string())),
            Some((a, _)) => (a, None),
            None => (key, None),
        };
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|_| ScannerError::InvalidTargetKey(key.to_string()))?;
        Ok((addr, sni))
    }
}

/// DNS-resolved seed input before filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSeed {
    pub cdn_set: String,
    pub server_name: String,
    pub addresses: Vec<Ipv4Addr>,
}

// ---------------------------------------------------------------------------
// Candidate generator, deduplicator & batched scan planner
// ---------------------------------------------------------------------------

/// Configuration controlling candidate generation and scan execution.
/// Mirrors `option.PsiphonScannerOptions` (`option/h_psiphon_scanner.go`).
#[derive(Debug, Clone)]
pub struct ScannerConfig {
    /// Custom IPv4 CIDRs; when non-empty, replaces built-in CDN sets.
    pub cidrs: Vec<Ipv4Cidr>,
    /// Server names paired with `cidrs` (empty SNI `None` is always also tried).
    pub server_names: Vec<String>,
    /// Subset of built-in CDN set names to include (empty = all).
    pub sets: Vec<String>,
    /// Port probed on candidate edges (default `443`).
    pub port: u16,
    /// Maximum accepted probe RTT (default `2s`).
    pub max_rtt: Duration,
    /// Per-probe timeout (default `3s`).
    pub probe_timeout: Duration,
    /// Maximum candidates probed per scan round/batch (default `256`).
    pub count: usize,
    /// Maximum concurrent probe worker threads (default `48`).
    pub concurrency: usize,
    /// Optional explicit concurrency used in deep-search mode (default `2 * concurrency`).
    pub deep_concurrency: Option<usize>,
    /// Answering edges wanted per CDN set before early stop (default `2`).
    pub candidates_per_cdn: usize,
    /// Search timeout controlling normal vs deep search (`None` = default 60s;
    /// negative or `> 180s` triggers deep search from start).
    pub search_timeout_secs: Option<i64>,
    /// Deterministic seed for per-network candidate-space walk.
    pub walk_seed: u64,
    /// When `true`, only confirmed tunnel connections earn positive cache
    /// points (matching Hiddify `ConfirmedOnly: true` for CDN TLS probes).
    pub confirmed_only: bool,
    /// Ranking strategy for sorting scan results.
    pub ranking_mode: RankingMode,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            cidrs: Vec::new(),
            server_names: Vec::new(),
            sets: Vec::new(),
            port: DEFAULT_CDN_PORT,
            max_rtt: DEFAULT_MAX_RTT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            count: DEFAULT_SCAN_COUNT,
            concurrency: DEFAULT_CONCURRENCY_DESKTOP,
            deep_concurrency: None,
            candidates_per_cdn: DEFAULT_CANDIDATES_PER_CDN,
            search_timeout_secs: None,
            walk_seed: 0x517C_C1B7_2722_0A95,
            confirmed_only: false,
            ranking_mode: RankingMode::HiddifyScoreThenRtt,
        }
    }
}

impl ScannerConfig {
    pub fn validate(&self) -> Result<(), ScannerError> {
        if self.port == 0 {
            return Err(ScannerError::InvalidConfig("port must be non-zero".into()));
        }
        if self.max_rtt.is_zero() || self.probe_timeout.is_zero() {
            return Err(ScannerError::InvalidConfig(
                "max_rtt and probe_timeout must be > 0".into(),
            ));
        }
        if self.count == 0 || self.concurrency == 0 || self.candidates_per_cdn == 0 {
            return Err(ScannerError::InvalidConfig(
                "count, concurrency, and candidates_per_cdn must be > 0".into(),
            ));
        }
        Ok(())
    }

    /// Resolve `(time_limit, is_deep)` using Hiddify's `SearchLimit` rules
    /// (`hiddify/edgescan/search.go:29-43`).
    pub fn search_limit(&self, deep_asked: bool) -> (Option<Duration>, bool) {
        let secs = self
            .search_timeout_secs
            .unwrap_or(DEFAULT_SEARCH_TIMEOUT.as_secs() as i64);
        if secs < 0 {
            (None, true)
        } else {
            let dur = Duration::from_secs(secs as u64);
            if dur > DEEP_SEARCH_ABOVE {
                (Some(dur), true)
            } else if deep_asked {
                (None, true)
            } else {
                (Some(dur), false)
            }
        }
    }

    pub fn effective_concurrency(&self, is_deep: bool) -> usize {
        if is_deep {
            self.deep_concurrency
                .unwrap_or_else(|| self.concurrency.saturating_mul(2))
                .max(1)
        } else {
            self.concurrency.max(1)
        }
    }
}

/// Generates deduplicated [`EdgeTarget`] lists from preferred cached targets,
/// DNS seeds, and CDN CIDR ranges.
pub struct CandidateGenerator;

impl CandidateGenerator {
    /// Build a deduplicated candidate list of up to `max_candidates` targets:
    /// 1. Preferred cached targets (excluding `exclude_addrs`).
    /// 2. DNS seeds (skipping `.redirect` names and non-public/private IPv4s;
    ///    taking at most one valid public IP per seed name, matching `h_scanner.go:124-137`).
    /// 3. Round-robin seeded walk across selected CDN sets (pairing each IP with
    ///    `None` (empty SNI) and each non-`.redirect` SNI of its set).
    pub fn generate(
        config: &ScannerConfig,
        available_sets: &[CdnEdgeSet],
        preferred: &[EdgeTarget],
        seeds: &[DnsSeed],
        exclude_addrs: &[SocketAddr],
        max_candidates: usize,
    ) -> Result<Vec<EdgeTarget>, ScannerError> {
        config.validate()?;
        if max_candidates == 0 {
            return Ok(Vec::new());
        }

        let excluded: HashSet<SocketAddr> = exclude_addrs.iter().copied().collect();
        let mut seen: HashSet<(SocketAddr, Option<String>)> = HashSet::new();
        let mut out: Vec<EdgeTarget> = Vec::with_capacity(max_candidates.min(1024));

        fn push_candidate(
            out: &mut Vec<EdgeTarget>,
            seen: &mut HashSet<(SocketAddr, Option<String>)>,
            excluded: &HashSet<SocketAddr>,
            max_candidates: usize,
            target: EdgeTarget,
        ) -> bool {
            if out.len() >= max_candidates {
                return false;
            }
            if excluded.contains(&target.addr) {
                return false;
            }
            let dedup_key = (target.addr, target.server_name.clone());
            if seen.insert(dedup_key) {
                out.push(target);
                true
            } else {
                false
            }
        }

        // 1. Preferred cached targets first
        for target in preferred {
            if out.len() >= max_candidates {
                return Ok(out);
            }
            push_candidate(&mut out, &mut seen, &excluded, max_candidates, target.clone());
        }

        // 2. DNS seeds (skip .redirect and non-public/private IPs; 1 IP per seed)
        for seed in seeds {
            if out.len() >= max_candidates {
                return Ok(out);
            }
            if seed.server_name.is_empty() || seed.server_name.ends_with(".redirect") {
                continue;
            }
            for &ip in &seed.addresses {
                if !is_public_global_ipv4(ip) {
                    continue;
                }
                let target = EdgeTarget::new(
                    ip,
                    config.port,
                    Some(seed.server_name.clone()),
                    seed.cdn_set.clone(),
                );
                if push_candidate(&mut out, &mut seen, &excluded, max_candidates, target) {
                    break;
                }
            }
        }

        // 3. Determine active sets
        let active_sets: Vec<CdnEdgeSet> = if !config.cidrs.is_empty() {
            vec![CdnEdgeSet {
                name: "user".to_string(),
                cidrs: config.cidrs.clone(),
                server_names: config.server_names.clone(),
                fronting_domain_patterns: Vec::new(),
            }]
        } else {
            available_sets
                .iter()
                .filter(|s| is_set_selected(&config.sets, &s.name))
                .cloned()
                .collect()
        };

        if active_sets.is_empty() {
            return Ok(out);
        }

        // Prepare per-set walkers (each set walks its CIDRs round-robin, and
        // tries SNI = None plus each valid server_name).
        struct SetWalker {
            name: String,
            cidrs: Vec<(Ipv4Cidr, SeededRangeWalk)>,
            snis: Vec<Option<String>>,
            cidr_cursor: usize,
            sni_cursor: usize,
            current_ip: Option<Ipv4Addr>,
            exhausted: bool,
        }

        impl SetWalker {
            fn next_target(&mut self, port: u16) -> Option<EdgeTarget> {
                if self.exhausted || self.cidrs.is_empty() {
                    return None;
                }
                loop {
                    if let Some(ip) = self.current_ip {
                        if self.sni_cursor < self.snis.len() {
                            let sni = self.snis[self.sni_cursor].clone();
                            self.sni_cursor += 1;
                            return Some(EdgeTarget::new(ip, port, sni, self.name.clone()));
                        }
                        self.current_ip = None;
                        self.sni_cursor = 0;
                    }
                    // Advance to next IP across CIDRs round-robin
                    let mut found = None;
                    let total = self.cidrs.len();
                    for _ in 0..total {
                        let idx = self.cidr_cursor % total;
                        self.cidr_cursor = (self.cidr_cursor + 1) % total;
                        let (cidr, walk) = &mut self.cidrs[idx];
                        while let Some(offset) = walk.next_index() {
                            if let Some(ip) = cidr.nth_ip(offset) {
                                if is_public_global_ipv4(ip) {
                                    found = Some(ip);
                                    break;
                                }
                            }
                        }
                        if found.is_some() {
                            break;
                        }
                    }
                    match found {
                        Some(ip) => {
                            self.current_ip = Some(ip);
                            self.sni_cursor = 0;
                        }
                        None => {
                            self.exhausted = true;
                            return None;
                        }
                    }
                }
            }
        }

        let mut walkers: Vec<SetWalker> = active_sets
            .into_iter()
            .enumerate()
            .map(|(set_idx, set)| {
                let mut snis: Vec<Option<String>> = vec![None];
                for s in set.server_names {
                    if !s.is_empty() && !s.ends_with(".redirect") && !snis.contains(&Some(s.clone()))
                    {
                        snis.push(Some(s));
                    }
                }
                let cidrs = set
                    .cidrs
                    .into_iter()
                    .enumerate()
                    .map(|(c_idx, cidr)| {
                        let seed = config
                            .walk_seed
                            .wrapping_add((set_idx as u64).wrapping_mul(0x9E37_79B9))
                            .wrapping_add((c_idx as u64).wrapping_mul(0xBF58_476D));
                        let walk = SeededRangeWalk::new(cidr.host_count(), seed);
                        (cidr, walk)
                    })
                    .collect();
                SetWalker {
                    name: set.name,
                    cidrs,
                    snis,
                    cidr_cursor: 0,
                    sni_cursor: 0,
                    current_ip: None,
                    exhausted: false,
                }
            })
            .collect();

        // Round-robin across sets until max_candidates reached or all exhausted
        while out.len() < max_candidates {
            let mut progressed = false;
            for walker in &mut walkers {
                if out.len() >= max_candidates {
                    break;
                }
                if let Some(target) = walker.next_target(config.port) {
                    progressed = true;
                    push_candidate(&mut out, &mut seen, &excluded, max_candidates, target);
                }
            }
            if !progressed {
                break;
            }
        }

        Ok(out)
    }
}

/// One batch in a multi-round [`ScanPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanBatch {
    pub batch_index: usize,
    pub is_deep: bool,
    pub concurrency: usize,
    pub targets: Vec<EdgeTarget>,
}

/// Batched scan plan partitioning a candidate pool into bounded rounds
/// (`batch_size = config.count`), respecting normal vs deep-search concurrency.
#[derive(Debug, Clone)]
pub struct ScanPlan {
    pub batches: Vec<ScanBatch>,
    pub time_limit: Option<Duration>,
    pub is_deep: bool,
}

impl ScanPlan {
    pub fn build(
        config: &ScannerConfig,
        candidates: Vec<EdgeTarget>,
        deep_asked: bool,
    ) -> Result<Self, ScannerError> {
        config.validate()?;
        if candidates.is_empty() {
            return Err(ScannerError::NoCandidates);
        }
        let (time_limit, is_deep) = config.search_limit(deep_asked);
        let concurrency = config.effective_concurrency(is_deep);
        let batch_size = config.count;
        let batches = candidates
            .chunks(batch_size)
            .enumerate()
            .map(|(idx, slice)| ScanBatch {
                batch_index: idx,
                is_deep,
                concurrency,
                targets: slice.to_vec(),
            })
            .collect();
        Ok(Self {
            batches,
            time_limit,
            is_deep,
        })
    }
}

// ---------------------------------------------------------------------------
// Per-network rating, scoring, ranking & TTL result cache
// ---------------------------------------------------------------------------

/// Policy tempering failure penalties (`hiddify/edgescan/score.go:38`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatingPolicy {
    pub failure_gap: Duration,
    pub recent_window: Duration,
    pub recent_floor: i32,
}

impl Default for RatingPolicy {
    fn default() -> Self {
        Self {
            failure_gap: FAILURE_PERIOD,
            recent_window: RECENT_WINDOW,
            recent_floor: RECENT_SCORE_FLOOR,
        }
    }
}

/// Cached score, latency, and success-rate statistics for one edge target on
/// one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeScoreRecord {
    pub target: EdgeTarget,
    /// Hiddify score in `SCORE_MIN (-10) ..= SCORE_MAX (10)`.
    pub score: i32,
    pub successes: u32,
    pub failures: u32,
    pub last_rtt: Option<Duration>,
    /// Exponentially smoothed RTT (microseconds) for composite scoring.
    pub avg_rtt_us: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub last_failure_ms: Option<u64>,
    pub updated_ms: u64,
}

impl EdgeScoreRecord {
    pub fn new(target: EdgeTarget, now_ms: u64) -> Self {
        Self {
            target,
            score: 0,
            successes: 0,
            failures: 0,
            last_rtt: None,
            avg_rtt_us: None,
            last_success_ms: None,
            last_failure_ms: None,
            updated_ms: now_ms,
        }
    }

    /// Record a successful probe/connection: resets negative score to 0 before
    /// adding `+1`, clamped to `SCORE_MAX` (`hiddify/rating/rating.go:46-57`).
    pub fn record_success(&mut self, rtt: Duration, now_ms: u64) {
        if self.score < 0 {
            self.score = 0;
        }
        self.score = (self.score + 1).clamp(SCORE_MIN, SCORE_MAX);
        self.successes = self.successes.saturating_add(1);
        self.last_success_ms = Some(now_ms);
        self.updated_ms = now_ms;
        if !rtt.is_zero() {
            self.last_rtt = Some(rtt);
            let sample = rtt.as_micros() as u64;
            self.avg_rtt_us = Some(match self.avg_rtt_us {
                Some(prev) => (prev * 3 + sample) / 4,
                None => sample,
            });
        }
    }

    /// Record a failure under `policy`: rate-limited to at most 1 penalty per
    /// `failure_gap`, and floored at `recent_floor` if succeeded within
    /// `recent_window` (`hiddify/rating/rating.go:132-143`).
    pub fn record_failure(&mut self, now_ms: u64, policy: RatingPolicy) -> bool {
        let gap_ms = policy.failure_gap.as_millis() as u64;
        if gap_ms > 0 {
            if let Some(last_fail) = self.last_failure_ms {
                if now_ms.saturating_sub(last_fail) < gap_ms {
                    return false;
                }
            }
        }
        self.failures = self.failures.saturating_add(1);
        self.last_failure_ms = Some(now_ms);
        self.updated_ms = now_ms;
        self.score = (self.score - 1).clamp(SCORE_MIN, SCORE_MAX);
        let recent_ms = policy.recent_window.as_millis() as u64;
        if recent_ms > 0 {
            if let Some(last_ok) = self.last_success_ms {
                if now_ms.saturating_sub(last_ok) <= recent_ms {
                    self.score = self.score.max(policy.recent_floor);
                }
            }
        }
        true
    }

    /// Empirical success rate in `[0.0, 1.0]`.
    pub fn success_rate(&self) -> f64 {
        let total = self.successes + self.failures;
        if total == 0 {
            0.0
        } else {
            self.successes as f64 / total as f64
        }
    }

    /// Selection weight (`2^(score / 2.5)`): `1.0` at 0, `16.0` at +10, `1/16` at -10.
    /// Source: `hiddify/rating/rating.go:65-67`.
    pub fn weight(&self) -> f64 {
        2.0f64.powf(self.score.clamp(SCORE_MIN, SCORE_MAX) as f64 / SCORE_DOUBLING)
    }

    /// Composite quality score combining success rate and RTT (higher is better).
    /// Range approx `0.0..=100.0`: `success_rate * 70 + latency_factor * 30`.
    pub fn composite_quality(&self, max_rtt: Duration) -> f64 {
        let sr = if self.successes + self.failures == 0 {
            0.5
        } else {
            self.success_rate()
        };
        let rtt_ms = self
            .last_rtt
            .map(|d| d.as_secs_f64() * 1000.0)
            .unwrap_or_else(|| max_rtt.as_secs_f64() * 1000.0);
        let max_ms = (max_rtt.as_secs_f64() * 1000.0).max(1.0);
        let latency_factor = (1.0 - (rtt_ms / max_ms).clamp(0.0, 1.0)).clamp(0.0, 1.0);
        sr * 70.0 + latency_factor * 30.0
    }
}

/// Result sorting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RankingMode {
    /// Upstream Hiddify ordering: highest Hiddify score first, then lowest RTT.
    HiddifyScoreThenRtt,
    /// Composite ordering blending success rate (70%) and latency (30%).
    CompositeLatencyAndSuccessRate,
}

/// One answering edge returned by a scan.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanResult {
    pub target: EdgeTarget,
    pub rtt: Duration,
    pub score: i32,
    pub success_rate: f64,
    pub composite_score: f64,
}

/// Sort scan results best-first according to `mode`.
pub fn rank_results(results: &mut [ScanResult], mode: RankingMode) {
    results.sort_by(|a, b| match mode {
        RankingMode::HiddifyScoreThenRtt => b
            .score
            .cmp(&a.score)
            .then_with(|| a.rtt.cmp(&b.rtt))
            .then_with(|| a.target.canonical_key().cmp(&b.target.canonical_key())),
        RankingMode::CompositeLatencyAndSuccessRate => b
            .composite_score
            .total_cmp(&a.composite_score)
            .then_with(|| a.rtt.cmp(&b.rtt))
            .then_with(|| a.target.canonical_key().cmp(&b.target.canonical_key())),
    });
}

#[derive(Debug, Clone)]
struct NetworkBucket {
    last_seen_ms: u64,
    records: HashMap<String, EdgeScoreRecord>,
}

/// Per-network result & rating cache with TTL expiration and bounded size.
/// Mirrors `edgescan.Book` (`hiddify/edgescan/score.go`).
#[derive(Debug, Clone)]
pub struct ScanResultCache {
    lifetime: Duration,
    max_records_per_network: usize,
    policy: RatingPolicy,
    networks: HashMap<String, NetworkBucket>,
}

impl Default for ScanResultCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_CACHE_LIFETIME,
            MAX_RECORDS_PER_NETWORK,
            RatingPolicy::default(),
        )
    }
}

impl ScanResultCache {
    pub fn new(
        lifetime: Duration,
        max_records_per_network: usize,
        policy: RatingPolicy,
    ) -> Self {
        Self {
            lifetime,
            max_records_per_network: max_records_per_network.max(1),
            policy,
            networks: HashMap::new(),
        }
    }

    pub fn record_success(&mut self, network: &str, target: &EdgeTarget, rtt: Duration, now_ms: u64) {
        let bucket = self
            .networks
            .entry(network.to_string())
            .or_insert_with(|| NetworkBucket {
                last_seen_ms: now_ms,
                records: HashMap::new(),
            });
        bucket.last_seen_ms = now_ms;
        let key = target.canonical_key();
        let rec = bucket
            .records
            .entry(key)
            .or_insert_with(|| EdgeScoreRecord::new(target.clone(), now_ms));
        rec.record_success(rtt, now_ms);
        self.evict_overflow(network);
    }

    /// Record a failure for a previously-known target on `network` (matching
    /// `hiddify/edgescan/score.go:220-235`: unknown random targets that never
    /// succeeded are not inserted into the cache).
    pub fn record_failure(&mut self, network: &str, target: &EdgeTarget, now_ms: u64) -> bool {
        let Some(bucket) = self.networks.get_mut(network) else {
            return false;
        };
        bucket.last_seen_ms = now_ms;
        let key = target.canonical_key();
        if let Some(rec) = bucket.records.get_mut(&key) {
            if rec.last_success_ms.is_some() {
                return rec.record_failure(now_ms, self.policy);
            }
        }
        false
    }

    pub fn get(&self, network: &str, target: &EdgeTarget, now_ms: u64) -> Option<&EdgeScoreRecord> {
        let ttl_ms = self.lifetime.as_millis() as u64;
        let bucket = self.networks.get(network)?;
        if ttl_ms > 0 && now_ms.saturating_sub(bucket.last_seen_ms) >= ttl_ms {
            return None;
        }
        let rec = bucket.records.get(&target.canonical_key())?;
        if ttl_ms > 0 && now_ms.saturating_sub(rec.updated_ms) >= ttl_ms {
            return None;
        }
        Some(rec)
    }

    /// Return non-expired cached targets for `network`, highest score first
    /// then lowest RTT.
    pub fn preferred_targets(&self, network: &str, now_ms: u64) -> Vec<EdgeTarget> {
        let ttl_ms = self.lifetime.as_millis() as u64;
        let Some(bucket) = self.networks.get(network) else {
            return Vec::new();
        };
        if ttl_ms > 0 && now_ms.saturating_sub(bucket.last_seen_ms) >= ttl_ms {
            return Vec::new();
        }
        let mut recs: Vec<&EdgeScoreRecord> = bucket
            .records
            .values()
            .filter(|r| ttl_ms == 0 || now_ms.saturating_sub(r.updated_ms) < ttl_ms)
            .collect();
        recs.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.last_rtt.cmp(&b.last_rtt))
                .then_with(|| a.target.canonical_key().cmp(&b.target.canonical_key()))
        });
        recs.into_iter().map(|r| r.target.clone()).collect()
    }

    /// Drop expired networks and expired target records, returning the total
    /// number of expired target entries pruned.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let ttl_ms = self.lifetime.as_millis() as u64;
        if ttl_ms == 0 {
            return 0;
        }
        let mut pruned = 0usize;
        let expired_nets: Vec<String> = self
            .networks
            .iter()
            .filter(|(_, b)| now_ms.saturating_sub(b.last_seen_ms) >= ttl_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for net in expired_nets {
            if let Some(b) = self.networks.remove(&net) {
                pruned += b.records.len();
            }
        }
        for bucket in self.networks.values_mut() {
            let before = bucket.records.len();
            bucket
                .records
                .retain(|_, r| now_ms.saturating_sub(r.updated_ms) < ttl_ms);
            pruned += before - bucket.records.len();
        }
        pruned
    }

    pub fn network_record_count(&self, network: &str) -> usize {
        self.networks
            .get(network)
            .map(|b| b.records.len())
            .unwrap_or(0)
    }

    fn evict_overflow(&mut self, network: &str) {
        let Some(bucket) = self.networks.get_mut(network) else {
            return;
        };
        while bucket.records.len() > self.max_records_per_network {
            let victim = bucket
                .records
                .iter()
                .min_by_key(|(k, r)| (r.score, r.updated_ms, (*k).clone()))
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                bucket.records.remove(&k);
            } else {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Fronting Override synthesis (`protocol/psiphon/h_scanner.go:428-476`)
// ---------------------------------------------------------------------------

/// Dial override grouping answering edges of a CDN set and SNI for Psiphon
/// tunnel-core injection (`FrontedMeekDialOverride` equivalent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontingOverride {
    pub override_id: String,
    pub cdn_set: String,
    pub dial_addresses: Vec<String>,
    pub sni_server_name: Option<String>,
    pub disable_sni: bool,
    pub alpn_protocols: Vec<String>,
}

/// Group ranked scan results into per-`(cdn_set, server_name)` fronting
/// overrides with at most `per_cdn` distinct IP addresses per CDN set.
pub fn build_fronting_overrides(
    results: &[ScanResult],
    per_cdn: usize,
) -> Vec<FrontingOverride> {
    let mut order: Vec<(String, Option<String>)> = Vec::new();
    let mut by_group: HashMap<(String, Option<String>), Vec<String>> = HashMap::new();
    let mut per_set: HashMap<String, usize> = HashMap::new();

    for res in results {
        let set = &res.target.cdn_set;
        if set.is_empty() || set == CURATED_SET_NAME {
            continue;
        }
        let count = per_set.get(set).copied().unwrap_or(0);
        if count >= per_cdn {
            continue;
        }
        let ip_str = res.target.addr.ip().to_string();
        let key = (set.clone(), res.target.server_name.clone());
        let list = by_group.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            Vec::new()
        });
        if list.contains(&ip_str) {
            continue;
        }
        list.push(ip_str);
        *per_set.entry(set.clone()).or_insert(0) += 1;
    }

    order
        .into_iter()
        .map(|(cdn_set, sni)| {
            let dial_addresses = by_group.remove(&(cdn_set.clone(), sni.clone())).unwrap();
            let disable_sni = sni.is_none();
            FrontingOverride {
                override_id: format!("hiddify-scan-{cdn_set}"),
                cdn_set,
                dial_addresses,
                sni_server_name: sni,
                disable_sni,
                alpn_protocols: vec!["http/1.1".to_string()],
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Probe trait, Cancellation, Concurrent Scheduler & Real TLS Probe Stub
// ---------------------------------------------------------------------------

/// Cooperative cancellation token shared across scanner worker threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Injectable probe executed against each CDN edge target.
pub trait EdgeProbe: Send + Sync {
    /// Probe `target` within `timeout`, respecting `cancel`, and return the
    /// measured handshake RTT on success.
    fn probe(
        &self,
        target: &EdgeTarget,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<Duration, ProbeError>;
}

/// **STUB / UNVERIFIED**: Placeholder for a real TLS/uTLS handshake probe
/// (`protocol/psiphon/h_scanner.go:322-340`).
///
/// Intentionally makes no network connections and always returns
/// [`ProbeError::UnimplementedStub`].
#[derive(Debug, Default, Clone)]
pub struct TlsEdgeProbeStub;

impl EdgeProbe for TlsEdgeProbeStub {
    fn probe(
        &self,
        _target: &EdgeTarget,
        _timeout: Duration,
        _cancel: &CancelToken,
    ) -> Result<Duration, ProbeError> {
        Err(ProbeError::UnimplementedStub(
            "TlsEdgeProbeStub: real TCP+TLS/uTLS edge handshake probe is not implemented (unverified)",
        ))
    }
}

/// Summary returned by [`ScanScheduler::run_batch`].
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub results: Vec<ScanResult>,
    pub probed_count: usize,
    pub failed_count: usize,
    pub timed_out_count: usize,
    pub stopped_early: bool,
    pub cancelled: bool,
}

/// Bounded-concurrency `std::thread` scan scheduler.
pub struct ScanScheduler;

impl ScanScheduler {
    /// Run a single [`ScanBatch`] concurrently over `probe`, enforcing bounded
    /// worker concurrency, per-probe timeout, `max_rtt`, external cancellation,
    /// per-CDN `candidates_per_cdn` early stopping, and `STABLE_SCORE` fast exit.
    ///
    /// Updates `cache` (recording failures ONLY if at least one target answered,
    /// matching `hiddify/edgescan/scanner.go:337-345`).
    pub fn run_batch(
        config: &ScannerConfig,
        network: &str,
        batch: &ScanBatch,
        probe: Arc<dyn EdgeProbe>,
        cache: &mut ScanResultCache,
        cancel: &CancelToken,
        now_ms: u64,
    ) -> Result<ScanReport, ScannerError> {
        config.validate()?;
        if batch.targets.is_empty() {
            return Err(ScannerError::NoCandidates);
        }
        if cancel.is_cancelled() {
            return Err(ScannerError::Cancelled);
        }

        // Compute global `enough` target count across distinct CDN sets in this batch.
        let distinct_sets: HashSet<&str> = batch
            .targets
            .iter()
            .map(|t| t.cdn_set.as_str())
            .collect();
        let enough = config
            .candidates_per_cdn
            .saturating_mul(distinct_sets.len().max(1));

        // Pre-read cached scores for stable-score early-exit decisions.
        let prior_scores: HashMap<String, i32> = batch
            .targets
            .iter()
            .filter_map(|t| {
                cache
                    .get(network, t, now_ms)
                    .map(|r| (t.canonical_key(), r.score))
            })
            .collect();
        let prior_scores = Arc::new(prior_scores);

        let queue = Arc::new(Mutex::new(VecDeque::from(batch.targets.clone())));
        let internal_stop = CancelToken::new();

        #[derive(Default)]
        struct SharedAcc {
            answered: Vec<(EdgeTarget, Duration)>,
            failed: Vec<EdgeTarget>,
            probed_count: usize,
            timed_out_count: usize,
            per_set_counts: HashMap<String, usize>,
            useful_count: usize,
            stopped_early: bool,
        }

        let acc = Arc::new(Mutex::new(SharedAcc::default()));
        let worker_count = batch.concurrency.min(batch.targets.len()).max(1);
        let max_rtt = config.max_rtt;
        let probe_timeout = config.probe_timeout;
        let candidates_per_cdn = config.candidates_per_cdn;
        let confirmed_only = config.confirmed_only;

        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let queue = Arc::clone(&queue);
            let probe = Arc::clone(&probe);
            let acc = Arc::clone(&acc);
            let ext_cancel = cancel.clone();
            let stop = internal_stop.clone();
            let prior_scores = Arc::clone(&prior_scores);

            handles.push(thread::spawn(move || loop {
                if ext_cancel.is_cancelled() || stop.is_cancelled() {
                    break;
                }
                let target = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let Some(target) = target else {
                    break;
                };

                // Combine external cancellation and internal early-stop into one token
                // checked before/during the probe.
                let probe_cancel = if ext_cancel.is_cancelled() {
                    ext_cancel.clone()
                } else {
                    stop.clone()
                };

                let started = Instant::now();
                let res = probe.probe(&target, probe_timeout, &probe_cancel);
                let elapsed = started.elapsed();

                if ext_cancel.is_cancelled() {
                    break;
                }

                let mut guard = acc.lock().unwrap_or_else(|e| e.into_inner());
                guard.probed_count += 1;

                match res {
                    Ok(rtt) if rtt <= max_rtt && elapsed <= probe_timeout => {
                        let key = target.canonical_key();
                        let prior = prior_scores.get(&key).copied().unwrap_or(0);
                        let effective_score = if confirmed_only {
                            prior
                        } else if prior < 0 {
                            1
                        } else {
                            (prior + 1).min(SCORE_MAX)
                        };

                        guard.answered.push((target.clone(), rtt));
                        let set_cnt = guard
                            .per_set_counts
                            .entry(target.cdn_set.clone())
                            .or_insert(0);
                        *set_cnt += 1;
                        if *set_cnt <= candidates_per_cdn {
                            guard.useful_count += 1;
                        }
                        if guard.useful_count >= enough || effective_score >= STABLE_SCORE {
                            guard.stopped_early = true;
                            stop.cancel();
                        }
                    }
                    Ok(_) => {
                        // Answered slower than max_rtt (or exceeded probe_timeout)
                        guard.timed_out_count += 1;
                        guard.failed.push(target);
                    }
                    Err(ProbeError::Timeout) => {
                        guard.timed_out_count += 1;
                        guard.failed.push(target);
                    }
                    Err(ProbeError::Cancelled) => {
                        // Cut off by cancellation, not a target failure
                    }
                    Err(_) => {
                        guard.failed.push(target);
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        let final_acc = Arc::try_unwrap(acc)
            .ok()
            .expect("all worker threads joined")
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());

        // Update cache: record successes (unless confirmed_only), and record
        // failures ONLY when at least one target answered.
        if !final_acc.answered.is_empty() {
            if !config.confirmed_only {
                for (target, rtt) in &final_acc.answered {
                    cache.record_success(network, target, *rtt, now_ms);
                }
            }
            for target in &final_acc.failed {
                cache.record_failure(network, target, now_ms);
            }
        }

        let mut results: Vec<ScanResult> = final_acc
            .answered
            .into_iter()
            .map(|(target, rtt)| {
                let rec = cache.get(network, &target, now_ms);
                let (score, success_rate, composite_score) = match rec {
                    Some(r) => (r.score, r.success_rate(), r.composite_quality(config.max_rtt)),
                    None => {
                        let mut tmp = EdgeScoreRecord::new(target.clone(), now_ms);
                        tmp.last_rtt = Some(rtt);
                        tmp.successes = 1;
                        (0, 1.0, tmp.composite_quality(config.max_rtt))
                    }
                };
                ScanResult {
                    target,
                    rtt,
                    score,
                    success_rate,
                    composite_score,
                }
            })
            .collect();

        rank_results(&mut results, config.ranking_mode);

        Ok(ScanReport {
            results,
            probed_count: final_acc.probed_count,
            failed_count: final_acc.failed.len(),
            timed_out_count: final_acc.timed_out_count,
            stopped_early: final_acc.stopped_early,
            cancelled: cancel.is_cancelled(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn cidr_parsing_public_filter_and_full_period_walk() {
        let cidr = Ipv4Cidr::parse("151.101.1.0/29").unwrap();
        assert_eq!(cidr.network(), Ipv4Addr::new(151, 101, 1, 0));
        assert_eq!(cidr.host_count(), 8);
        assert!(cidr.contains(Ipv4Addr::new(151, 101, 1, 7)));
        assert!(!cidr.contains(Ipv4Addr::new(151, 101, 1, 8)));

        // Full-period permutation hits every index 0..8 exactly once
        let mut walk = SeededRangeWalk::new(8, 12345);
        let mut seen = HashSet::new();
        while let Some(idx) = walk.next_index() {
            assert!(seen.insert(idx));
        }
        assert_eq!(seen.len(), 8);

        assert!(is_public_global_ipv4(Ipv4Addr::new(151, 101, 1, 1)));
        assert!(!is_public_global_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_public_global_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_public_global_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_public_global_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        for non_public in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(192, 88, 99, 1),
        ] {
            assert!(!is_public_global_ipv4(non_public), "{non_public}");
        }
        assert!(is_public_global_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(is_public_global_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        assert!(Ipv4Cidr::parse("1.2.3.4/33").is_err());
        assert!(Ipv4Cidr::parse("not-a-cidr").is_err());
    }

    #[test]
    fn candidate_generation_deduplicates_filters_seeds_and_interleaves() {
        let cfg = ScannerConfig {
            sets: vec!["built-in-fastly".to_string(), "psiphon-akamai".to_string()],
            walk_seed: 77,
            ..Default::default()
        };
        let sets = builtin_cdn_sets();

        let preferred_t = EdgeTarget::new(
            Ipv4Addr::new(151, 101, 1, 1),
            443,
            Some("www.fastly.com".to_string()),
            "fastly",
        );
        let excluded_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(151, 101, 1, 2), 443));

        let seeds = vec![
            // Duplicate of preferred -> must be deduplicated
            DnsSeed {
                cdn_set: "fastly".into(),
                server_name: "www.fastly.com".into(),
                addresses: vec![Ipv4Addr::new(151, 101, 1, 1)],
            },
            // Poisoned private IP + valid public IP -> skips private, picks public
            DnsSeed {
                cdn_set: "psiphon-akamai".into(),
                server_name: "www.akamai.com".into(),
                addresses: vec![
                    Ipv4Addr::new(10, 10, 34, 35),
                    Ipv4Addr::new(23, 215, 0, 42),
                ],
            },
            // .redirect pseudo-domain -> skipped
            DnsSeed {
                cdn_set: "fastly".into(),
                server_name: "fastly.redirect".into(),
                addresses: vec![Ipv4Addr::new(151, 101, 2, 2)],
            },
            // Excluded IP -> skipped
            DnsSeed {
                cdn_set: "fastly".into(),
                server_name: "github.com".into(),
                addresses: vec![Ipv4Addr::new(151, 101, 1, 2)],
            },
        ];

        let list = CandidateGenerator::generate(
            &cfg,
            &sets,
            &[preferred_t.clone()],
            &seeds,
            &[excluded_addr],
            20,
        )
        .unwrap();

        assert_eq!(list.len(), 20);
        assert_eq!(list[0], preferred_t);
        assert_eq!(list[1].addr, "23.215.0.42:443".parse().unwrap());
        assert!(list.iter().all(|t| t.addr != excluded_addr));
        assert!(list
            .iter()
            .all(|t| t.server_name.as_deref() != Some("fastly.redirect")));

        // Verify strict uniqueness by (addr, server_name)
        let unique: HashSet<_> = list
            .iter()
            .map(|t| (t.addr, t.server_name.clone()))
            .collect();
        assert_eq!(unique.len(), list.len());

        // Verify both sets appear (round-robin interleaving)
        assert!(list.iter().any(|t| t.cdn_set == "fastly"));
        assert!(list.iter().any(|t| t.cdn_set == "psiphon-akamai"));
        // Verify empty SNI (None) is included
        assert!(list.iter().any(|t| t.server_name.is_none()));
    }

    #[test]
    fn scan_plan_batching_and_deep_search_rules() {
        let mut cfg = ScannerConfig {
            count: 3,
            concurrency: 10,
            ..Default::default()
        };
        let candidates: Vec<EdgeTarget> = (1..=8u8)
            .map(|i| EdgeTarget::new(Ipv4Addr::new(151, 101, 1, i), 443, None, "fastly"))
            .collect();

        // Normal search (default 60s)
        let plan = ScanPlan::build(&cfg, candidates.clone(), false).unwrap();
        assert!(!plan.is_deep);
        assert_eq!(plan.time_limit, Some(Duration::from_secs(60)));
        assert_eq!(plan.batches.len(), 3);
        assert_eq!(plan.batches[0].targets.len(), 3);
        assert_eq!(plan.batches[1].targets.len(), 3);
        assert_eq!(plan.batches[2].targets.len(), 2);
        assert_eq!(plan.batches[0].concurrency, 10);

        // Deep search asked -> unlimited time, 2x concurrency
        let deep = ScanPlan::build(&cfg, candidates.clone(), true).unwrap();
        assert!(deep.is_deep);
        assert_eq!(deep.time_limit, None);
        assert_eq!(deep.batches[0].concurrency, 20);

        // search_timeout > 180s -> deep from start with explicit limit
        cfg.search_timeout_secs = Some(300);
        let long_deep = ScanPlan::build(&cfg, candidates.clone(), false).unwrap();
        assert!(long_deep.is_deep);
        assert_eq!(long_deep.time_limit, Some(Duration::from_secs(300)));

        // search_timeout < 0 -> unlimited deep from start
        cfg.search_timeout_secs = Some(-1);
        let inf_deep = ScanPlan::build(&cfg, candidates, false).unwrap();
        assert!(inf_deep.is_deep);
        assert_eq!(inf_deep.time_limit, None);
    }

    struct FakeProbe {
        in_flight: AtomicUsize,
        peak_in_flight: AtomicUsize,
        latencies: HashMap<String, Result<Duration, ProbeError>>,
        delay: Duration,
    }

    impl FakeProbe {
        fn new(latencies: HashMap<String, Result<Duration, ProbeError>>, delay: Duration) -> Self {
            Self {
                in_flight: AtomicUsize::new(0),
                peak_in_flight: AtomicUsize::new(0),
                latencies,
                delay,
            }
        }
    }

    impl EdgeProbe for FakeProbe {
        fn probe(
            &self,
            target: &EdgeTarget,
            _timeout: Duration,
            cancel: &CancelToken,
        ) -> Result<Duration, ProbeError> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
            if !self.delay.is_zero() {
                thread::sleep(self.delay);
            }
            let out = if cancel.is_cancelled() {
                Err(ProbeError::Cancelled)
            } else {
                self.latencies
                    .get(&target.canonical_key())
                    .cloned()
                    .unwrap_or_else(|| Err(ProbeError::ConnectionRefused("dead".into())))
            };
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            out
        }
    }

    #[test]
    fn concurrent_scheduler_bounds_concurrency_ranks_and_updates_cache() {
        let cfg = ScannerConfig {
            concurrency: 3,
            candidates_per_cdn: 2,
            max_rtt: Duration::from_millis(500),
            probe_timeout: Duration::from_secs(2),
            ranking_mode: RankingMode::CompositeLatencyAndSuccessRate,
            ..Default::default()
        };

        let t_fast = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 1), 443, Some("www.fastly.com".into()), "fastly");
        let t_slow = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 2), 443, Some("www.fastly.com".into()), "fastly");
        let t_too_slow = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 3), 443, None, "fastly");
        let t_ak = EdgeTarget::new(Ipv4Addr::new(23, 215, 0, 1), 443, Some("www.akamai.com".into()), "psiphon-akamai");
        let t_dead = EdgeTarget::new(Ipv4Addr::new(23, 215, 0, 2), 443, None, "psiphon-akamai");

        let mut map = HashMap::new();
        map.insert(t_fast.canonical_key(), Ok(Duration::from_millis(40)));
        map.insert(t_slow.canonical_key(), Ok(Duration::from_millis(220)));
        map.insert(t_too_slow.canonical_key(), Ok(Duration::from_millis(900))); // > max_rtt
        map.insert(t_ak.canonical_key(), Ok(Duration::from_millis(90)));
        map.insert(t_dead.canonical_key(), Err(ProbeError::Timeout));

        let probe = Arc::new(FakeProbe::new(map, Duration::from_millis(5)));
        let batch = ScanBatch {
            batch_index: 0,
            is_deep: false,
            concurrency: cfg.concurrency,
            targets: vec![
                t_slow.clone(),
                t_too_slow.clone(),
                t_fast.clone(),
                t_dead.clone(),
                t_ak.clone(),
            ],
        };

        let mut cache = ScanResultCache::default();
        let cancel = CancelToken::new();
        let report = ScanScheduler::run_batch(
            &cfg,
            "wifi-home",
            &batch,
            probe.clone(),
            &mut cache,
            &cancel,
            10_000,
        )
        .unwrap();

        assert!(probe.peak_in_flight.load(Ordering::SeqCst) <= 3);
        assert_eq!(report.results.len(), 3);
        assert_eq!(report.timed_out_count, 2); // t_too_slow + t_dead(Timeout)
        // Best first by composite score (all 100% success, so lowest RTT wins)
        assert_eq!(report.results[0].target, t_fast);
        assert_eq!(report.results[1].target, t_ak);
        assert_eq!(report.results[2].target, t_slow);

        // Fronting overrides group by (cdn_set, server_name), capped at per_cdn
        let overrides = build_fronting_overrides(&report.results, 1);
        assert_eq!(overrides.len(), 2);
        assert_eq!(overrides[0].override_id, "hiddify-scan-fastly");
        assert_eq!(overrides[0].dial_addresses, vec!["151.101.1.1"]);
        assert_eq!(overrides[1].override_id, "hiddify-scan-psiphon-akamai");
        assert_eq!(overrides[1].dial_addresses, vec!["23.215.0.1"]);
    }

    #[test]
    fn zero_answer_scan_does_not_penalize_cached_targets_and_cancellation_works() {
        let cfg = ScannerConfig {
            concurrency: 2,
            ..Default::default()
        };
        let t = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 9), 443, None, "fastly");
        let mut cache = ScanResultCache::default();
        cache.record_success("net1", &t, Duration::from_millis(50), 1_000);
        assert_eq!(cache.get("net1", &t, 1_000).unwrap().score, 1);

        // All probes fail -> score must NOT be decremented!
        let probe = Arc::new(FakeProbe::new(HashMap::new(), Duration::ZERO));
        let batch = ScanBatch {
            batch_index: 0,
            is_deep: false,
            concurrency: 2,
            targets: vec![t.clone()],
        };
        let report = ScanScheduler::run_batch(
            &cfg,
            "net1",
            &batch,
            probe.clone(),
            &mut cache,
            &CancelToken::new(),
            5_000_000,
        )
        .unwrap();
        assert!(report.results.is_empty());
        assert_eq!(cache.get("net1", &t, 5_000_000).unwrap().score, 1);

        // Pre-cancelled token returns ScannerError::Cancelled
        let cancel = CancelToken::new();
        cancel.cancel();
        assert_eq!(
            ScanScheduler::run_batch(&cfg, "net1", &batch, probe, &mut cache, &cancel, 6_000_000)
                .unwrap_err(),
            ScannerError::Cancelled
        );
    }

    #[test]
    fn rating_policy_cache_ttl_expiration_and_eviction() {
        let policy = RatingPolicy {
            failure_gap: Duration::from_secs(3600),
            recent_window: Duration::from_secs(7 * 24 * 3600),
            recent_floor: -5,
        };
        let mut cache = ScanResultCache::new(Duration::from_secs(100), 2, policy);

        let t1 = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 1), 443, None, "fastly");
        let t2 = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 2), 443, None, "fastly");
        let t3 = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 3), 443, None, "fastly");

        cache.record_success("wifi", &t1, Duration::from_millis(30), 1_000);
        cache.record_success("wifi", &t1, Duration::from_millis(30), 2_000); // score 2
        cache.record_success("wifi", &t2, Duration::from_millis(50), 3_000); // score 1
        // Failure within failure_gap is suppressed after first penalty
        assert!(cache.record_failure("wifi", &t2, 4_000)); // score -> 0
        assert!(!cache.record_failure("wifi", &t2, 5_000)); // within 1h gap -> ignored
        assert_eq!(cache.get("wifi", &t2, 5_000).unwrap().score, 0);

        // Capacity is 2: inserting t3 evicts lowest-score t2
        cache.record_success("wifi", &t3, Duration::from_millis(40), 6_000); // score 1
        assert_eq!(cache.network_record_count("wifi"), 2);
        assert!(cache.get("wifi", &t2, 6_000).is_none());
        assert_eq!(cache.preferred_targets("wifi", 6_000), vec![t1.clone(), t3.clone()]);

        // TTL is 100s (100_000ms): at t=105_000ms, t1 (updated 2_000) expired, t3 (6_000) alive
        assert!(cache.get("wifi", &t1, 105_000).is_none());
        assert!(cache.get("wifi", &t3, 105_000).is_some());
        assert_eq!(cache.prune_expired(105_000), 1);
        assert_eq!(cache.network_record_count("wifi"), 1);

        // Entire network expires at t=200_000ms
        assert_eq!(cache.prune_expired(200_000), 1);
        assert_eq!(cache.network_record_count("wifi"), 0);
    }

    #[test]
    fn tls_probe_stub_explicitly_reports_unimplemented() {
        let stub = TlsEdgeProbeStub;
        let t = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 1), 443, Some("www.fastly.com".into()), "fastly");
        assert!(matches!(
            stub.probe(&t, Duration::from_secs(1), &CancelToken::new()),
            Err(ProbeError::UnimplementedStub(_))
        ));
    }

    #[test]
    fn target_key_roundtrip_edge_set_precedence_and_stable_early_stop() {
        let t = EdgeTarget::new(
            Ipv4Addr::new(151, 101, 1, 5),
            443,
            Some("www.fastly.com".into()),
            "fastly",
        );
        let key = t.canonical_key();
        assert_eq!(key, "151.101.1.5:443|www.fastly.com");
        let (addr, sni) = EdgeTarget::parse_key(&key).unwrap();
        assert_eq!(addr, t.addr);
        assert_eq!(sni, t.server_name);

        let no_sni = EdgeTarget::new(Ipv4Addr::new(151, 101, 1, 6), 443, None, "fastly");
        assert_eq!(no_sni.canonical_key(), "151.101.1.6:443");
        assert_eq!(EdgeTarget::parse_key("151.101.1.6:443").unwrap(), (no_sni.addr, None));
        assert!(EdgeTarget::parse_key("not-an-addr").is_err());

        // Specific CDN set takes precedence over curated-fronting
        let sets = vec![
            CdnEdgeSet {
                name: CURATED_SET_NAME.into(),
                cidrs: vec![Ipv4Cidr::parse("151.101.1.5/32").unwrap()],
                server_names: vec![],
                fronting_domain_patterns: vec![],
            },
            CdnEdgeSet {
                name: "fastly".into(),
                cidrs: vec![Ipv4Cidr::parse("151.101.0.0/16").unwrap()],
                server_names: vec![],
                fronting_domain_patterns: vec![],
            },
        ];
        assert_eq!(
            find_edge_set(Ipv4Addr::new(151, 101, 1, 5), &sets).as_deref(),
            Some("fastly")
        );

        // Stable score triggers early stop even with 1 worker and many remaining targets
        let mut cache = ScanResultCache::default();
        for ts in [1_000, 2_000, 3_000] {
            cache.record_success("corp", &t, Duration::from_millis(20), ts);
        }
        assert_eq!(cache.get("corp", &t, 3_000).unwrap().score, STABLE_SCORE);

        let mut map = HashMap::new();
        map.insert(t.canonical_key(), Ok(Duration::from_millis(25)));
        let cfg = ScannerConfig {
            concurrency: 1,
            candidates_per_cdn: 5,
            confirmed_only: true,
            ..Default::default()
        };
        let mut targets = vec![t.clone()];
        for i in 10..20u8 {
            targets.push(EdgeTarget::new(Ipv4Addr::new(151, 101, 1, i), 443, None, "fastly"));
        }
        let batch = ScanBatch {
            batch_index: 0,
            is_deep: false,
            concurrency: 1,
            targets,
        };
        let report = ScanScheduler::run_batch(
            &cfg,
            "corp",
            &batch,
            Arc::new(FakeProbe::new(map, Duration::ZERO)),
            &mut cache,
            &CancelToken::new(),
            4_000,
        )
        .unwrap();
        assert!(report.stopped_early);
        assert_eq!(report.probed_count, 1);
        assert_eq!(report.results.len(), 1);
        // confirmed_only=true leaves score unchanged until caller confirms tunnel
        assert_eq!(cache.get("corp", &t, 4_000).unwrap().score, STABLE_SCORE);
    }
}
