//! Pure Rust DNS client supporting UDP (with TC->TCP fallback), TCP,
//! DoT (TLS), DoH (HTTPS with custom headers), system `local`, `hosts`
//! (predefined + hosts_path), and `fakeip` (IPv4 + IPv6) pool allocation.
//!
//! Implemented:
//! - `lookup()` / `lookup_with()` / `lookup_ctx()` with strategy
//!   (`prefer_ipv4`/`prefer_ipv6`/`ipv4_only`/`ipv6_only`), optional server tag
//!   selection, and optional inbound tag context.
//! - `exchange()` / `exchange_ctx()` raw DNS wire forwarding for UDP/TCP/DoT/DoH,
//!   plus synthetic responses for `fakeip` (A + AAAA when `inet6_range` set),
//!   `hosts`, `local`, `reject`, and `predefined` rules.
//! - `dns.rules[]` routing with matchers (`domain`, `domain_suffix`, `domain_keyword`,
//!   `domain_regex`, `query_type`, `inbound`, `invert`, logical `and`/`or`),
//!   and actions (`route` + legacy `{server,...}`, `reject`, `predefined`).
//! - Response cache keyed `(server_key, strategy, host, ecs, rewrite_ttl)` for lookups and
//!   `(server_key, qtype, qclass, qname, ecs, rewrite_ttl, edns(do,udp_size), rd, ad, cd)` for wire
//!   exchanges (hits decrement RR TTLs by entry age; queries whose response may depend on
//!   client EDNS options or other non-keyed fields bypass the wire cache), honouring
//!   `dns.disable_cache`, `dns.cache_capacity` (LRU eviction; `< 1024` ignored -> default 4096),
//!   `dns.disable_expire`, `dns.independent_cache` (false=shared across servers, true=per-server),
//!   and per-rule `disable_cache`/`rewrite_ttl`.
//! - EDNS0 Client Subnet (RFC 7871) wired for global/server/rule `client_subnet`.
//! - Strict validation: unknown top-level, server, fakeip, or rule fields and
//!   unsupported server types/fields/rule matchers/actions return explicit errors
//!   at `DnsClient::new()`.
//! - `parse_dns_query()` safe RFC 1035 question parser shared with router DNS sniffing.

use anyhow::{anyhow, Result};
use rand::Rng;
use regex::Regex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// In-flight DNS exchanges/lookups.
const DNS_MAX_CONCURRENT: usize = 256;
/// Tasks admitted into `acquire_permit` at once (the admission
/// permit is released once a `DNS_MAX_CONCURRENT` slot is taken,
/// so this bounds tasks parked waiting for a slot). Sized well
/// past the in-flight cap for burst headroom: a legitimate burst
/// queues for up to 1s instead of failing fast, while a flood
/// still parks at most this many caller tasks.
const DNS_MAX_WAITERS: usize = DNS_MAX_CONCURRENT + 2048;
const DEFAULT_CACHE_CAPACITY: usize = 4096;
const MIN_CACHE_CAPACITY: usize = 1024;
const DEFAULT_CACHE_TTL_SECS: u32 = 60;
const REJECT_THROTTLE_LIMIT: usize = 50;
const REJECT_THROTTLE_WINDOW: Duration = Duration::from_secs(30);

const QTYPE_A: u16 = 1;
const QTYPE_NS: u16 = 2;
const QTYPE_CNAME: u16 = 5;
const QTYPE_SOA: u16 = 6;
const QTYPE_PTR: u16 = 12;
const QTYPE_MX: u16 = 15;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SRV: u16 = 33;
const QTYPE_OPT: u16 = 41;

const RCODE_NOERROR: u8 = 0;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

const EDNS_OPTION_ECS: u16 = 8;

static CRYPTO_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = crate::tls_util::ring_provider().install_default();
    });
}

fn tls_client_config() -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder_with_provider(std::sync::Arc::new(crate::tls_util::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub struct DnsClient {
    servers: Vec<DnsServer>,
    rules: Vec<DnsRule>,
    has_query_type_rule: bool,
    default_idx: usize,
    default_strategy: String,
    /// Global EDNS0 client subnet (RFC 7871) applied when neither rule nor server overrides it.
    client_subnet: Option<ClientSubnet>,
    /// Bounded response cache for lookups and wire exchanges.
    cache: DnsCache,
    /// Bounded Rejected DNS Response Cache (RDRC) for legacy address-filter DNS rules.
    rdrc: RdrcCache,
    /// Concurrency cap: exchange/lookup are spawned per query by
    /// several inbounds; without a bound a query flood accumulates
    /// unbounded sockets/tasks. Excess queues briefly (burst
    /// absorption) then fails, rather than failing instantly.
    sem: Arc<tokio::sync::Semaphore>,
    /// Admission bound for `acquire_permit`: without it a flood
    /// parks unbounded caller tasks for the 1s queue window.
    /// Sized for burst absorption (a page load / app start can
    /// resolve far more than `DNS_MAX_CONCURRENT` hosts at once);
    /// excess beyond it fails fast instead of queueing.
    waiters: Arc<tokio::sync::Semaphore>,
    /// Attached outbound registry used by `DnsServer.detour` to route DNS transport
    /// through constrained outbounds (Step 2/3).
    registry: std::sync::RwLock<Option<crate::core::Registry>>,
    /// Shared router `rule_set` map attached by `Router::new` for DNS `rule_set`
    /// domain/IP matching. Never held across `.await`.
    rule_sets: std::sync::RwLock<
        Option<Arc<std::sync::RwLock<HashMap<String, Vec<crate::route::HeadlessRule>>>>>,
    >,
}

struct DnsServer {
    tag: String,
    kind: ServerKind,
    strategy: Option<String>,
    client_subnet: Option<ClientSubnet>,
    detour: Option<String>,
}

enum ServerKind {
    Udp {
        host: String,
        port: u16,
    },
    Tcp {
        host: String,
        port: u16,
    },
    Tls {
        host: String,
        port: u16,
    },
    Https {
        host: String,
        port: u16,
        path: String,
        headers: Vec<(String, String)>,
    },
    Quic {
        host: String,
        port: u16,
        tls: crate::dns_quic::DnsTlsOpts,
    },
    H3 {
        host: String,
        port: u16,
        path: String,
        headers: Vec<(String, String)>,
        tls: crate::dns_quic::DnsTlsOpts,
    },
    Local,
    Hosts(HostsTable),
    FakeIp {
        v4: Option<Box<FakeIpPool>>,
        v6: Option<Box<FakeIpPoolV6>>,
    },
}

struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    fn lookup(&self, host: &str) -> Option<&[IpAddr]> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        self.entries.get(&key).map(|v| v.as_slice())
    }
}

/// EDNS0 Client Subnet (RFC 7871) option payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct ClientSubnet {
    family: u16, // 1 = IPv4, 2 = IPv6
    source_prefix: u8,
    addr_bytes: Vec<u8>,
}

impl ClientSubnet {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (ip, pfx) = if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|e| anyhow!("invalid client_subnet IP '{trimmed}': {e}"))?;
            let pfx: u8 = pfx_s
                .parse()
                .map_err(|e| anyhow!("invalid client_subnet prefix '{trimmed}': {e}"))?;
            (ip, pfx)
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|e| anyhow!("invalid client_subnet '{trimmed}': {e}"))?;
            let default_pfx = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            (ip, default_pfx)
        };

        let (family, max_pfx, full_bytes): (u16, u8, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (1, 32, v4.octets().to_vec()),
            IpAddr::V6(v6) => (2, 128, v6.octets().to_vec()),
        };
        if pfx > max_pfx {
            return Err(anyhow!(
                "invalid client_subnet prefix > {max_pfx}: '{trimmed}'"
            ));
        }

        let byte_len = (pfx as usize).div_ceil(8);
        let mut addr_bytes = full_bytes[..byte_len].to_vec();
        let rem_bits = pfx % 8;
        if rem_bits != 0 && !addr_bytes.is_empty() {
            let mask = !0u8 << (8 - rem_bits);
            if let Some(last) = addr_bytes.last_mut() {
                *last &= mask;
            }
        }
        Ok(Self {
            family,
            source_prefix: pfx,
            addr_bytes,
        })
    }

    /// Format in canonical CIDR form matching Go `netip.Prefix.String()`
    /// (e.g. `"1.2.3.0/24"` or compressed IPv6 `"2001:db8::/32"`).
    fn to_cidr_string(&self) -> String {
        match self.family {
            1 => {
                let mut oct = [0u8; 4];
                let n = self.addr_bytes.len().min(4);
                oct[..n].copy_from_slice(&self.addr_bytes[..n]);
                format!("{}/{}", Ipv4Addr::from(oct), self.source_prefix)
            }
            2 => {
                let mut oct = [0u8; 16];
                let n = self.addr_bytes.len().min(16);
                oct[..n].copy_from_slice(&self.addr_bytes[..n]);
                format!("{}/{}", Ipv6Addr::from(oct), self.source_prefix)
            }
            _ => String::new(),
        }
    }
}

/// Upstream `sing-box 1.14.11` bbolt `rdrc2` entry:
/// `rdrc2/<server_tag>/<u16_be(qtype) || fqdn_dot> = i64_be(expire_unix_secs)`.
/// Secondary bucket is ALWAYS `transport_tag` (never includes `\x00<ecs>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BboltRdrcEntry {
    pub server_tag: String,
    pub key: Vec<u8>,
    pub expire_unix_secs: i64,
}

const RDRC_MAX_ENTRIES: usize = 16384;
const RDRC_DEFAULT_TIMEOUT_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RdrcKey {
    server_tag: String,
    qtype: u16,
    fqdn_dot: String,
    egress_scope: String,
}

struct RdrcInner {
    map: HashMap<RdrcKey, (i64, u64)>,
    order: VecDeque<(u64, RdrcKey)>,
    seq: u64,
}

struct RdrcCache {
    inner: Mutex<RdrcInner>,
    timeout_secs: AtomicU64,
    persist_enabled: AtomicBool,
}

impl RdrcCache {
    fn new() -> Self {
        Self {
            inner: Mutex::new(RdrcInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                seq: 0,
            }),
            timeout_secs: AtomicU64::new(RDRC_DEFAULT_TIMEOUT_SECS),
            persist_enabled: AtomicBool::new(false),
        }
    }

    fn configure(&self, timeout: Duration, persist: bool) {
        let secs = timeout.as_secs().max(1);
        self.timeout_secs.store(secs, Ordering::SeqCst);
        self.persist_enabled.store(persist, Ordering::SeqCst);
    }

    fn make_key(server_tag: &str, qtype: u16, host: &str, egress_scope: &str) -> RdrcKey {
        let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
        let mut fqdn_dot = String::with_capacity(trimmed.len() + 1);
        fqdn_dot.push_str(&trimmed);
        fqdn_dot.push('.');
        RdrcKey {
            server_tag: server_tag.to_string(),
            qtype,
            fqdn_dot,
            egress_scope: egress_scope.to_string(),
        }
    }

    fn is_rejected(&self, server_tag: &str, qtype: u16, host: &str, egress_scope: &str) -> bool {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let key = Self::make_key(server_tag, qtype, host, egress_scope);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match g.map.get(&key) {
            Some(&(exp, _)) if now_unix < exp => true,
            Some(_) => {
                g.map.remove(&key);
                false
            }
            None => false,
        }
    }

    fn record_rejected_with_exp(&self, key: RdrcKey, expire_unix_secs: i64) -> bool {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.map.len() >= RDRC_MAX_ENTRIES && !g.map.contains_key(&key) {
            // First purge expired entries.
            g.map.retain(|_, (exp, _)| *exp > now_unix);
            // If still at capacity, evict oldest entries.
            while g.map.len() >= RDRC_MAX_ENTRIES {
                let Some((old_seq, old_k)) = g.order.pop_front() else {
                    break;
                };
                if g.map.get(&old_k).is_some_and(|&(_, s)| s == old_seq) {
                    g.map.remove(&old_k);
                }
            }
        }
        g.seq = g.seq.wrapping_add(1);
        let seq = g.seq;
        let is_public_scope = key.egress_scope.is_empty();
        g.map.insert(key.clone(), (expire_unix_secs, seq));
        g.order.push_back((seq, key));
        let inner = &mut *g;
        if inner.order.len() > (inner.map.len() * 2).max(1024) {
            let map = &inner.map;
            inner
                .order
                .retain(|(s, k)| map.get(k).is_some_and(|&(_, cur)| cur == *s));
        }
        is_public_scope && self.persist_enabled.load(Ordering::SeqCst)
    }

    fn record_rejected(
        &self,
        server_tag: &str,
        qtype: u16,
        host: &str,
        egress_scope: &str,
    ) -> bool {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let ttl = self.timeout_secs.load(Ordering::SeqCst).min(i32::MAX as u64) as i64;
        let exp = now_unix.saturating_add(ttl);
        let key = Self::make_key(server_tag, qtype, host, egress_scope);
        self.record_rejected_with_exp(key, exp)
    }

    fn cleanup_expired(&self) -> usize {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner = &mut *g;
        let before = inner.map.len();
        inner.map.retain(|_, (exp, _)| *exp > now_unix);
        let map = &inner.map;
        inner
            .order
            .retain(|(s, k)| map.get(k).is_some_and(|&(_, cur)| cur == *s));
        before.saturating_sub(inner.map.len())
    }

    /// Export non-expired public-scope RDRC entries for upstream bbolt `rdrc2`.
    /// Entries with non-empty `egress_scope` (WARP/detour isolation) are NEVER persisted.
    fn snapshot_bbolt(&self) -> Vec<BboltRdrcEntry> {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (k, &(exp, _)) in &g.map {
            if !k.egress_scope.is_empty() || exp <= now_unix {
                continue;
            }
            let mut bkey = Vec::with_capacity(2 + k.fqdn_dot.len());
            bkey.extend_from_slice(&k.qtype.to_be_bytes());
            bkey.extend_from_slice(k.fqdn_dot.as_bytes());
            out.push(BboltRdrcEntry {
                server_tag: k.server_tag.clone(),
                key: bkey,
                expire_unix_secs: exp,
            });
        }
        out
    }

    fn restore_bbolt(&self, entries: &[BboltRdrcEntry]) -> usize {
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let mut restored = 0usize;
        for e in entries {
            if e.server_tag.is_empty() || e.key.len() < 3 || e.expire_unix_secs <= now_unix {
                continue;
            }
            let qtype = u16::from_be_bytes([e.key[0], e.key[1]]);
            let Ok(qname) = std::str::from_utf8(&e.key[2..]) else {
                continue;
            };
            let trimmed = qname.trim_end_matches('.').to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            let key = Self::make_key(&e.server_tag, qtype, &trimmed, "");
            self.record_rejected_with_exp(key, e.expire_unix_secs);
            restored += 1;
        }
        restored
    }
}

/// Upstream `sing-box 1.14.11` bbolt `dns_cache` entry:
/// `dns_cache/<subbucket>/<key> = i64_be(expire_unix_secs) || raw_dns_wire`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BboltDnsEntry {
    pub subbucket: Vec<u8>,
    pub key: Vec<u8>,
    pub expire_unix_secs: i64,
    pub wire: Vec<u8>,
}

pub(crate) fn format_dns_bbolt_subbucket(server_tag: &str, ecs: Option<&str>) -> Vec<u8> {
    match ecs {
        Some(e) if !e.is_empty() => {
            let mut out = Vec::with_capacity(server_tag.len() + 1 + e.len());
            out.extend_from_slice(server_tag.as_bytes());
            out.push(0);
            out.extend_from_slice(e.as_bytes());
            out
        }
        _ => server_tag.as_bytes().to_vec(),
    }
}

pub(crate) fn format_dns_bbolt_key(qtype: u16, host: &str) -> Vec<u8> {
    let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
    let mut out = Vec::with_capacity(2 + trimmed.len() + 1);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(trimmed.as_bytes());
    out.push(b'.');
    out
}

/// Convert a legacy v1 JSON `store_dns` snapshot into upstream bbolt `dns_cache`
/// wire entries during automatic JSON -> bbolt migration. Corrupt, expired, or
/// non-empty `egress_scope` (WARP-isolated) entries are safely dropped.
pub(crate) fn migrate_legacy_json_dns_to_bbolt(value: &Value) -> Vec<BboltDnsEntry> {
    let Ok(snap) = serde_json::from_value::<PersistedDnsCache>(value.clone()) else {
        return Vec::new();
    };
    if snap.version != DNS_CACHE_PERSIST_VERSION {
        return Vec::new();
    }
    let now_ms = unix_time_ms();
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(Vec<u8>, Vec<u8>)> = std::collections::HashSet::new();
    for entry in &snap.wire {
        if !entry.key.egress_scope.is_empty()
            || entry.key.qclass != 1
            || !entry.key.rd
            || entry.key.ad
            || entry.key.cd
            || entry.expires_at_ms <= now_ms
            || entry.response.len() < 12
        {
            continue;
        }
        let tag = if entry.key.server_key.is_empty() {
            "default"
        } else {
            entry.key.server_key.as_str()
        };
        let ecs_str = entry.key.ecs.as_ref().map(|e| e.to_cidr_string());
        let subbucket = format_dns_bbolt_subbucket(tag, ecs_str.as_deref());
        let key = format_dns_bbolt_key(entry.key.qtype, &entry.key.qname);
        if seen.insert((subbucket.clone(), key.clone())) {
            out.push(BboltDnsEntry {
                subbucket,
                key,
                expire_unix_secs: (entry.expires_at_ms / 1000).min(i64::MAX as u64) as i64,
                wire: entry.response.clone(),
            });
        }
    }
    for entry in &snap.lookup {
        if !entry.key.egress_scope.is_empty()
            || entry.expires_at_ms <= now_ms
            || entry.ips.is_empty()
        {
            continue;
        }
        let tag = if entry.key.server_key.is_empty() {
            "default"
        } else {
            entry.key.server_key.as_str()
        };
        let ecs_str = entry.key.ecs.as_ref().map(|e| e.to_cidr_string());
        let subbucket = format_dns_bbolt_subbucket(tag, ecs_str.as_deref());
        let rem_secs = entry
            .expires_at_ms
            .saturating_sub(now_ms)
            .div_ceil(1000)
            .clamp(1, u32::MAX as u64) as u32;
        let exp_secs = (entry.expires_at_ms / 1000).min(i64::MAX as u64) as i64;
        for (qtype, fam_ips) in [
            (
                QTYPE_A,
                entry
                    .ips
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv4())
                    .collect::<Vec<_>>(),
            ),
            (
                QTYPE_AAAA,
                entry
                    .ips
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv6())
                    .collect::<Vec<_>>(),
            ),
        ] {
            if fam_ips.is_empty() {
                continue;
            }
            let key = format_dns_bbolt_key(qtype, &entry.key.host);
            if !seen.insert((subbucket.clone(), key.clone())) {
                continue;
            }
            if let Ok(q) = build_query(0, &entry.key.host, qtype) {
                let wire = build_synthetic_response_ttl(&q, q.len(), &fam_ips, qtype, rem_secs);
                out.push(BboltDnsEntry {
                    subbucket: subbucket.clone(),
                    key,
                    expire_unix_secs: exp_secs,
                    wire,
                });
            }
        }
    }
    out
}

// ============================================================================
// Response Cache (lookup + wire exchange)
// ============================================================================

/// `(server_key, strategy, host, effective_ecs, rewrite_ttl, egress_scope)`
type LookupCacheKey = (
    String,
    String,
    String,
    Option<ClientSubnet>,
    Option<u32>,
    String,
);
/// `(server_key, qtype, qclass, qname, effective_ecs, rewrite_ttl, edns, rd, ad, cd, egress_scope)`
/// where `edns` is `None` for a plain (no-OPT) query or `Some((do_bit,
/// udp_payload_size))`. QCLASS, EDNS presence/DO/UDP-size, RD/AD/CD and
/// `egress_scope` all change upstream answers or trust boundaries, so all
/// are in the key (DNS-01 + M1 cache isolation).
type WireCacheKey = (
    String,
    u16,
    u16,
    String,
    Option<ClientSubnet>,
    Option<u32>,
    Option<(bool, u16)>,
    bool,
    bool,
    bool,
    String,
);

/// On-disk DNS cache snapshot version (`experimental.cache_file.store_dns`).
const DNS_CACHE_PERSIST_VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
struct PersistedLookupKey {
    server_key: String,
    strategy: String,
    host: String,
    ecs: Option<ClientSubnet>,
    rewrite_ttl: Option<u32>,
    #[serde(default)]
    egress_scope: String,
}

impl PersistedLookupKey {
    fn from_key(key: &LookupCacheKey) -> Self {
        Self {
            server_key: key.0.clone(),
            strategy: key.1.clone(),
            host: key.2.clone(),
            ecs: key.3.clone(),
            rewrite_ttl: key.4,
            egress_scope: key.5.clone(),
        }
    }

    fn into_key(self) -> LookupCacheKey {
        (
            self.server_key,
            self.strategy,
            self.host,
            self.ecs,
            self.rewrite_ttl,
            self.egress_scope,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedWireKey {
    server_key: String,
    qtype: u16,
    qclass: u16,
    qname: String,
    ecs: Option<ClientSubnet>,
    rewrite_ttl: Option<u32>,
    edns: Option<(bool, u16)>,
    rd: bool,
    ad: bool,
    cd: bool,
    #[serde(default)]
    egress_scope: String,
}

impl PersistedWireKey {
    fn from_key(key: &WireCacheKey) -> Self {
        Self {
            server_key: key.0.clone(),
            qtype: key.1,
            qclass: key.2,
            qname: key.3.clone(),
            ecs: key.4.clone(),
            rewrite_ttl: key.5,
            edns: key.6,
            rd: key.7,
            ad: key.8,
            cd: key.9,
            egress_scope: key.10.clone(),
        }
    }

    fn into_key(self) -> WireCacheKey {
        (
            self.server_key,
            self.qtype,
            self.qclass,
            self.qname,
            self.ecs,
            self.rewrite_ttl,
            self.edns,
            self.rd,
            self.ad,
            self.cd,
            self.egress_scope,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedLookupEntry {
    key: PersistedLookupKey,
    ips: Vec<IpAddr>,
    inserted_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedWireEntry {
    key: PersistedWireKey,
    response: Vec<u8>,
    inserted_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedDnsCache {
    version: u32,
    lookup: Vec<PersistedLookupEntry>,
    wire: Vec<PersistedWireEntry>,
}

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

struct TimedEntry<V> {
    value: V,
    /// Upstream server tag that produced this entry (preserved even when
    /// `independent_cache == false` clears `server_key` in the memory key, so
    /// bbolt `dns_cache/<tag[\x00ecs]>` matches `sing-box v1.14.11`).
    origin_server_tag: String,
    inserted_at: Instant,
    expires_at: Instant,
    /// Age inherited from a restored persistent entry. Kept separately so
    /// restored entries do not require `Instant` to represent process
    /// downtime (which would underflow after a reboot).
    age_offset: Duration,
    seq: u64,
}

struct BoundedCache<K, V> {
    map: HashMap<K, TimedEntry<V>>,
    order: VecDeque<(u64, K)>,
    use_seq: u64,
}

impl<K, V> Default for BoundedCache<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            use_seq: 0,
        }
    }
}

impl<K: Eq + std::hash::Hash + Clone, V: Clone> BoundedCache<K, V> {
    fn compact(&mut self, bound: usize) {
        if self.order.len() > bound.saturating_mul(2).max(256) {
            let map = &self.map;
            self.order
                .retain(|(seq, k)| map.get(k).is_some_and(|e| e.seq == *seq));
        }
    }

    fn get(&mut self, key: &K, disable_expire: bool) -> Option<V> {
        self.get_with_age(key, disable_expire).map(|(v, _)| v)
    }

    /// Like `get`, but also returns how long ago the entry was inserted so
    /// wire-cache hits can decrement RR TTLs by the entry age (DNS-01).
    fn get_with_age(&mut self, key: &K, disable_expire: bool) -> Option<(V, Duration)> {
        let now = Instant::now();
        let entry = self.map.get(key)?;
        let expired = !disable_expire && now >= entry.expires_at;
        if expired {
            self.map.remove(key);
            return None;
        }
        self.use_seq = self.use_seq.wrapping_add(1);
        let seq = self.use_seq;
        let (val, age) = {
            let entry = self.map.get_mut(key)?;
            entry.seq = seq;
            (
                entry.value.clone(),
                entry
                    .age_offset
                    .saturating_add(now.duration_since(entry.inserted_at)),
            )
        };
        self.order.push_back((seq, key.clone()));
        let len = self.map.len();
        self.compact(len);
        Some((val, age))
    }

    fn insert(&mut self, key: K, value: V, ttl: Duration, capacity: usize) {
        self.insert_tagged(key, String::new(), value, ttl, capacity);
    }

    fn insert_tagged(
        &mut self,
        key: K,
        origin_server_tag: String,
        value: V,
        ttl: Duration,
        capacity: usize,
    ) {
        if capacity == 0 {
            return;
        }
        let inserted_at = Instant::now();
        let expires_at = inserted_at + ttl;
        self.insert_entry(
            key,
            TimedEntry {
                value,
                origin_server_tag,
                inserted_at,
                expires_at,
                age_offset: Duration::ZERO,
                seq: 0,
            },
            capacity,
        );
    }

    /// Restore an entry persisted with wall-clock timestamps. `expired` is
    /// preserved as an immediately-expired entry for `disable_expire=true`.
    fn insert_restored(
        &mut self,
        key: K,
        value: V,
        age: Duration,
        remaining: Duration,
        expired: bool,
        capacity: usize,
    ) {
        self.insert_restored_tagged(key, String::new(), value, age, remaining, expired, capacity);
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_restored_tagged(
        &mut self,
        key: K,
        origin_server_tag: String,
        value: V,
        age: Duration,
        remaining: Duration,
        expired: bool,
        capacity: usize,
    ) {
        if capacity == 0 {
            return;
        }
        let now = Instant::now();
        let expires_at = if expired {
            now
        } else {
            // Cap restored TTL so crafted/corrupt timestamps (e.g. u64::MAX)
            // never panic Instant::add.
            let capped = remaining.min(Duration::from_secs(i32::MAX as u64));
            now.checked_add(capped).unwrap_or(now)
        };
        self.insert_entry(
            key,
            TimedEntry {
                value,
                origin_server_tag,
                inserted_at: now,
                expires_at,
                age_offset: age,
                seq: 0,
            },
            capacity,
        );
    }

    fn insert_entry(&mut self, key: K, mut entry: TimedEntry<V>, capacity: usize) {
        self.use_seq = self.use_seq.wrapping_add(1);
        let seq = self.use_seq;
        entry.seq = seq;
        if self.map.contains_key(&key) {
            self.map.insert(key.clone(), entry);
            self.order.push_back((seq, key));
            self.compact(capacity);
            return;
        }
        while self.map.len() >= capacity {
            let Some((old_seq, oldest)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&oldest).is_some_and(|e| e.seq == old_seq) {
                self.map.remove(&oldest);
                break;
            }
        }
        self.order.push_back((seq, key.clone()));
        self.map.insert(key, entry);
        self.compact(capacity);
    }
}

struct DnsCache {
    disable_cache: bool,
    disable_expire: bool,
    independent_cache: bool,
    capacity: usize,
    lookup: Mutex<BoundedCache<LookupCacheKey, Vec<IpAddr>>>,
    wire: Mutex<BoundedCache<WireCacheKey, Vec<u8>>>,
    /// `experimental.cache_file.store_dns` sink. Writes are coalesced by the
    /// Clash API saver; mutations only mark dirty + wake it.
    persist_enabled: AtomicBool,
    persist_generation: AtomicU64,
    persist_notify: tokio::sync::Notify,
}

impl DnsCache {
    fn new(
        disable_cache: bool,
        disable_expire: bool,
        independent_cache: bool,
        capacity: usize,
    ) -> Self {
        Self {
            disable_cache,
            disable_expire,
            independent_cache,
            capacity,
            lookup: Mutex::new(BoundedCache::default()),
            wire: Mutex::new(BoundedCache::default()),
            persist_enabled: AtomicBool::new(false),
            persist_generation: AtomicU64::new(0),
            persist_notify: tokio::sync::Notify::new(),
        }
    }

    fn enable_persistence(&self) {
        self.persist_enabled.store(true, Ordering::SeqCst);
    }

    fn mark_dirty(&self) {
        if self.persist_enabled.load(Ordering::SeqCst) {
            self.persist_generation.fetch_add(1, Ordering::SeqCst);
            self.persist_notify.notify_one();
        }
    }

    fn snapshot(&self) -> PersistedDnsCache {
        let now_i = Instant::now();
        let now_ms = unix_time_ms();
        let mut lookup = Vec::new();
        let mut wire = Vec::new();
        if !self.disable_cache {
            for (key, entry) in &self.lookup.lock().unwrap_or_else(|e| e.into_inner()).map {
                if !self.disable_expire && now_i >= entry.expires_at {
                    continue;
                }
                let age = entry
                    .age_offset
                    .saturating_add(now_i.saturating_duration_since(entry.inserted_at));
                let age_ms = age.as_millis().min(u64::MAX as u128) as u64;
                let remaining = entry.expires_at.saturating_duration_since(now_i);
                let remaining_ms = remaining.as_millis().min(u64::MAX as u128) as u64;
                lookup.push(PersistedLookupEntry {
                    key: PersistedLookupKey::from_key(key),
                    ips: entry.value.clone(),
                    inserted_at_ms: now_ms.saturating_sub(age_ms),
                    expires_at_ms: now_ms.saturating_add(remaining_ms),
                });
            }
            for (key, entry) in &self.wire.lock().unwrap_or_else(|e| e.into_inner()).map {
                if !self.disable_expire && now_i >= entry.expires_at {
                    continue;
                }
                let age = entry
                    .age_offset
                    .saturating_add(now_i.saturating_duration_since(entry.inserted_at));
                let age_ms = age.as_millis().min(u64::MAX as u128) as u64;
                let remaining = entry.expires_at.saturating_duration_since(now_i);
                let remaining_ms = remaining.as_millis().min(u64::MAX as u128) as u64;
                wire.push(PersistedWireEntry {
                    key: PersistedWireKey::from_key(key),
                    response: entry.value.clone(),
                    inserted_at_ms: now_ms.saturating_sub(age_ms),
                    expires_at_ms: now_ms.saturating_add(remaining_ms),
                });
            }
        }
        PersistedDnsCache {
            version: DNS_CACHE_PERSIST_VERSION,
            lookup,
            wire,
        }
    }

    fn restore(&self, snap: &PersistedDnsCache) -> Result<usize> {
        if snap.version != DNS_CACHE_PERSIST_VERSION {
            return Err(anyhow!(
                "cache_file dns snapshot version {} unsupported (expected {DNS_CACHE_PERSIST_VERSION})",
                snap.version
            ));
        }
        if self.disable_cache || self.capacity == 0 {
            return Ok(0);
        }
        let now_ms = unix_time_ms();
        let mut restored = 0usize;
        {
            let mut guard = self.lookup.lock().unwrap_or_else(|e| e.into_inner());
            for entry in &snap.lookup {
                if entry.inserted_at_ms > entry.expires_at_ms {
                    continue;
                }
                let expired = entry.expires_at_ms <= now_ms;
                if expired && !self.disable_expire {
                    continue;
                }
                let age = Duration::from_millis(now_ms.saturating_sub(entry.inserted_at_ms));
                let remaining = Duration::from_millis(entry.expires_at_ms.saturating_sub(now_ms));
                guard.insert_restored(
                    entry.key.clone().into_key(),
                    entry.ips.clone(),
                    age,
                    remaining,
                    expired,
                    self.capacity,
                );
                restored += 1;
            }
        }
        {
            let mut guard = self.wire.lock().unwrap_or_else(|e| e.into_inner());
            for entry in &snap.wire {
                if entry.inserted_at_ms > entry.expires_at_ms {
                    continue;
                }
                let expired = entry.expires_at_ms <= now_ms;
                if expired && !self.disable_expire {
                    continue;
                }
                let age = Duration::from_millis(now_ms.saturating_sub(entry.inserted_at_ms));
                let remaining = Duration::from_millis(entry.expires_at_ms.saturating_sub(now_ms));
                guard.insert_restored(
                    entry.key.clone().into_key(),
                    entry.response.clone(),
                    age,
                    remaining,
                    expired,
                    self.capacity,
                );
                restored += 1;
            }
        }
        Ok(restored)
    }

    fn server_key(&self, server_tag: &str) -> String {
        if self.independent_cache {
            server_tag.to_string()
        } else {
            String::new()
        }
    }

    fn get_lookup(&self, key: &LookupCacheKey) -> Option<Vec<IpAddr>> {
        if self.disable_cache {
            return None;
        }
        let mut guard = self.lookup.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(key, self.disable_expire)
    }

    fn put_lookup(&self, key: LookupCacheKey, ips: Vec<IpAddr>, ttl_secs: u32) {
        let fallback_tag = key.0.clone();
        self.put_lookup_tagged(key, fallback_tag, ips, ttl_secs);
    }

    fn put_lookup_tagged(
        &self,
        key: LookupCacheKey,
        origin_server_tag: String,
        ips: Vec<IpAddr>,
        ttl_secs: u32,
    ) {
        if self.disable_cache || ttl_secs == 0 {
            return;
        }
        let mut guard = self.lookup.lock().unwrap_or_else(|e| e.into_inner());
        if self.capacity == 0 {
            return;
        }
        guard.insert_tagged(
            key,
            origin_server_tag,
            ips,
            Duration::from_secs(ttl_secs as u64),
            self.capacity,
        );
        drop(guard);
        self.mark_dirty();
    }

    fn get_wire(&self, key: &WireCacheKey) -> Option<(Vec<u8>, Duration)> {
        if self.disable_cache {
            return None;
        }
        let mut guard = self.wire.lock().unwrap_or_else(|e| e.into_inner());
        guard.get_with_age(key, self.disable_expire)
    }

    fn put_wire(&self, key: WireCacheKey, resp: Vec<u8>, ttl_secs: u32) {
        let fallback_tag = key.0.clone();
        self.put_wire_tagged(key, fallback_tag, resp, ttl_secs);
    }

    fn put_wire_tagged(
        &self,
        key: WireCacheKey,
        origin_server_tag: String,
        resp: Vec<u8>,
        ttl_secs: u32,
    ) {
        if self.disable_cache || ttl_secs == 0 {
            return;
        }
        let mut guard = self.wire.lock().unwrap_or_else(|e| e.into_inner());
        if self.capacity == 0 {
            return;
        }
        guard.insert_tagged(
            key,
            origin_server_tag,
            resp,
            Duration::from_secs(ttl_secs as u64),
            self.capacity,
        );
        drop(guard);
        self.mark_dirty();
    }
}

// ============================================================================
// DNS Rules (Matchers + Actions)
// ============================================================================

struct DnsRule {
    matcher: DnsRuleMatcher,
    action: DnsRuleAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogicalMode {
    And,
    Or,
}

enum DnsRuleMatcher {
    Default(DnsDefaultMatcher),
    Logical {
        mode: LogicalMode,
        rules: Vec<DnsRuleMatcher>,
        invert: bool,
    },
}

struct DnsDefaultMatcher {
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<Regex>,
    query_type: Vec<u16>,
    inbound: Vec<String>,
    rule_set: Vec<String>,
    rule_set_ip_cidr_accept_empty: bool,
    ip_cidr: crate::route::IpRangeList,
    ip_is_private: bool,
    ip_accept_any: bool,
    invert: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreMatchResult {
    /// Rule definitely does not match; skip without querying server.
    NoMatch,
    /// Rule already matches unconditionally; accept response without address filtering.
    MatchDirect,
    /// Rule pre-matched and requires post-response IP address filtering.
    MatchNeedsAddressFilter,
}

struct DnsMatchContext<'a> {
    domain: &'a str,
    query_type: Option<u16>,
    inbound: Option<&'a str>,
}

/// RFC 7686 §2: `.onion` (and bare `onion`) special-use domain names MUST NOT be
/// forwarded to upstream/root DNS resolvers unless explicitly overridden by a
/// domain-targeting `dns.rules[]` entry.
fn is_rfc7686_onion(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("onion") || crate::proto_tor::is_onion_host(trimmed)
}

impl DnsRuleMatcher {
    fn uses_query_type(&self) -> bool {
        match self {
            DnsRuleMatcher::Default(m) => !m.query_type.is_empty(),
            DnsRuleMatcher::Logical { rules, .. } => rules.iter().any(|r| r.uses_query_type()),
        }
    }

    fn collect_rule_sets(&self, out: &mut Vec<String>) {
        match self {
            DnsRuleMatcher::Default(m) => {
                for rs in &m.rule_set {
                    out.push(rs.clone());
                }
            }
            DnsRuleMatcher::Logical { rules, .. } => {
                for r in rules {
                    r.collect_rule_sets(out);
                }
            }
        }
    }

    fn has_explicit_ip_fields(&self) -> bool {
        match self {
            DnsRuleMatcher::Default(m) => {
                !m.ip_cidr.is_empty()
                    || m.ip_is_private
                    || m.ip_accept_any
                    || m.rule_set_ip_cidr_accept_empty
            }
            DnsRuleMatcher::Logical { rules, .. } => {
                rules.iter().any(|r| r.has_explicit_ip_fields())
            }
        }
    }

    /// Returns true if this matcher explicitly filters by domain name (non-inverted),
    /// distinguishing explicit `.onion` overrides from generic rules (e.g. `inbound`-only)
    /// under the RFC 7686 `.onion` NXDOMAIN guard.
    fn explicitly_targets_domain(&self) -> bool {
        match self {
            DnsRuleMatcher::Default(m) => {
                !m.invert
                    && (!m.domain.is_empty()
                        || !m.domain_suffix.is_empty()
                        || !m.domain_keyword.is_empty()
                        || !m.domain_regex.is_empty())
            }
            DnsRuleMatcher::Logical {
                mode: LogicalMode::And,
                rules,
                invert,
            } => !*invert && rules.iter().any(|r| r.explicitly_targets_domain()),
            DnsRuleMatcher::Logical {
                mode: LogicalMode::Or,
                rules,
                invert,
            } => {
                !*invert
                    && !rules.is_empty()
                    && rules.iter().all(|r| r.explicitly_targets_domain())
            }
        }
    }

    fn has_address_filter(
        &self,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        match self {
            DnsRuleMatcher::Default(m) => m.has_address_filter(rule_sets),
            DnsRuleMatcher::Logical { rules, .. } => {
                rules.iter().any(|r| r.has_address_filter(rule_sets))
            }
        }
    }

    fn pre_match(
        &self,
        ctx: &DnsMatchContext<'_>,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> PreMatchResult {
        match self {
            DnsRuleMatcher::Default(m) => m.pre_match(ctx, rule_sets),
            DnsRuleMatcher::Logical {
                mode,
                rules,
                invert,
            } => {
                if !self.has_address_filter(rule_sets) {
                    let m = match mode {
                        LogicalMode::And => rules
                            .iter()
                            .all(|r| r.pre_match(ctx, rule_sets) == PreMatchResult::MatchDirect),
                        LogicalMode::Or => rules
                            .iter()
                            .any(|r| r.pre_match(ctx, rule_sets) == PreMatchResult::MatchDirect),
                    };
                    return if m ^ *invert {
                        PreMatchResult::MatchDirect
                    } else {
                        PreMatchResult::NoMatch
                    };
                }
                // Tri-state evaluation (true / false / needs_addr_filter).
                let mut any_unknown = false;
                let short_circuit = match mode {
                    LogicalMode::And => {
                        for r in rules {
                            match r.pre_match(ctx, rule_sets) {
                                PreMatchResult::NoMatch => {
                                    return if *invert {
                                        PreMatchResult::MatchDirect
                                    } else {
                                        PreMatchResult::NoMatch
                                    };
                                }
                                PreMatchResult::MatchNeedsAddressFilter => any_unknown = true,
                                PreMatchResult::MatchDirect => {}
                            }
                        }
                        if any_unknown {
                            None
                        } else {
                            Some(true)
                        }
                    }
                    LogicalMode::Or => {
                        for r in rules {
                            match r.pre_match(ctx, rule_sets) {
                                PreMatchResult::MatchDirect => {
                                    return if *invert {
                                        PreMatchResult::NoMatch
                                    } else {
                                        PreMatchResult::MatchDirect
                                    };
                                }
                                PreMatchResult::MatchNeedsAddressFilter => any_unknown = true,
                                PreMatchResult::NoMatch => {}
                            }
                        }
                        if any_unknown {
                            None
                        } else {
                            Some(false)
                        }
                    }
                };
                match short_circuit {
                    Some(v) => {
                        if v ^ *invert {
                            PreMatchResult::MatchDirect
                        } else {
                            PreMatchResult::NoMatch
                        }
                    }
                    None => PreMatchResult::MatchNeedsAddressFilter,
                }
            }
        }
    }

    fn matches_with_ips(
        &self,
        ctx: &DnsMatchContext<'_>,
        ips: &[IpAddr],
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        match self {
            DnsRuleMatcher::Default(m) => m.matches_with_ips(ctx, ips, rule_sets),
            DnsRuleMatcher::Logical {
                mode,
                rules,
                invert,
            } => {
                let m = match mode {
                    LogicalMode::And => rules.iter().all(|r| r.matches_with_ips(ctx, ips, rule_sets)),
                    LogicalMode::Or => rules.iter().any(|r| r.matches_with_ips(ctx, ips, rule_sets)),
                };
                if *invert {
                    !m
                } else {
                    m
                }
            }
        }
    }
}

impl DnsDefaultMatcher {
    fn rule_sets_have_ip(
        &self,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        let Some(sets) = rule_sets else {
            return false;
        };
        self.rule_set.iter().any(|tag| {
            sets.get(tag)
                .is_some_and(|rules| rules.iter().any(|r| r.has_ip_matcher()))
        })
    }

    fn rule_sets_have_domain(
        &self,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        let Some(sets) = rule_sets else {
            return false;
        };
        self.rule_set.iter().any(|tag| {
            sets.get(tag)
                .is_some_and(|rules| rules.iter().any(|r| r.has_domain_matcher()))
        })
    }

    fn has_address_filter(
        &self,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        !self.ip_cidr.is_empty()
            || self.ip_is_private
            || self.ip_accept_any
            || self.rule_sets_have_ip(rule_sets)
    }

    fn non_dest_match(&self, ctx: &DnsMatchContext<'_>) -> bool {
        if !self.inbound.is_empty() {
            match ctx.inbound {
                Some(inb) if self.inbound.iter().any(|x| x == inb) => {}
                _ => return false,
            }
        }
        if !self.query_type.is_empty() {
            match ctx.query_type {
                Some(qt) if self.query_type.contains(&qt) => {}
                _ => return false,
            }
        }
        true
    }

    fn domain_hit(
        &self,
        ctx: &DnsMatchContext<'_>,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        if self.domain.iter().any(|d| d == ctx.domain)
            || self
                .domain_suffix
                .iter()
                .any(|suf| match_suffix(ctx.domain, suf))
            || self
                .domain_keyword
                .iter()
                .any(|kw| ctx.domain.contains(kw.as_str()))
            || self.domain_regex.iter().any(|re| re.is_match(ctx.domain))
        {
            return true;
        }
        if let Some(sets) = rule_sets {
            for tag in &self.rule_set {
                if let Some(rules) = sets.get(tag) {
                    if rules.iter().any(|r| r.matches_dns_domain(ctx.domain)) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn ip_hit(
        &self,
        ips: &[IpAddr],
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        if ips.is_empty() {
            return !self.rule_set.is_empty() && self.rule_set_ip_cidr_accept_empty;
        }
        if self.ip_accept_any {
            return true;
        }
        for &ip in ips {
            if !self.ip_cidr.is_empty() && self.ip_cidr.contains(ip) {
                return true;
            }
            if self.ip_is_private && crate::route::is_private_ip(ip) {
                return true;
            }
            if let Some(sets) = rule_sets {
                for tag in &self.rule_set {
                    if let Some(rules) = sets.get(tag) {
                        if rules.iter().any(|r| r.matches_dns_ip(ip)) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Exact upstream `sing-box 1.14.11` 12-row Legacy Address Filter pre-match semantics:
    /// - Pure address filter (no domain*): always enters address filter (`accepted = ip_hit ^ invert`).
    /// - Mixed domain* + ip_cidr/rule_set (same destination group -> `(dom_hit || ip_hit) ^ invert`):
    ///   - `invert=false, dom=true`  -> `MatchDirect` (no address filter, no RDRC)
    ///   - `invert=false, dom=false` -> `NoMatch` (skip rule)
    ///   - `invert=true,  dom=true`  -> `NoMatch` (skip rule)
    ///   - `invert=true,  dom=false` -> `MatchNeedsAddressFilter` (evaluate `!ip_hit`)
    fn pre_match(
        &self,
        ctx: &DnsMatchContext<'_>,
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> PreMatchResult {
        let non_dest = self.non_dest_match(ctx);
        let has_dom = !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty()
            || self.rule_sets_have_domain(rule_sets);
        let has_addr = self.has_address_filter(rule_sets);
        let has_empty_rs = !self.rule_set.is_empty() && !has_dom && !has_addr;

        if !has_addr {
            let matched = non_dest
                && !has_empty_rs
                && (!has_dom || self.domain_hit(ctx, rule_sets));
            return if matched ^ self.invert {
                PreMatchResult::MatchDirect
            } else {
                PreMatchResult::NoMatch
            };
        }

        if !non_dest {
            return if self.invert {
                PreMatchResult::MatchDirect
            } else {
                PreMatchResult::NoMatch
            };
        }

        if !has_dom {
            // Pure address filter: pre-match passes into post-response IP check.
            return PreMatchResult::MatchNeedsAddressFilter;
        }

        let dom_hit = self.domain_hit(ctx, rule_sets);
        match (self.invert, dom_hit) {
            (false, true) => PreMatchResult::MatchDirect,
            (false, false) => PreMatchResult::NoMatch,
            (true, true) => PreMatchResult::NoMatch,
            (true, false) => PreMatchResult::MatchNeedsAddressFilter,
        }
    }

    fn matches_with_ips(
        &self,
        ctx: &DnsMatchContext<'_>,
        ips: &[IpAddr],
        rule_sets: Option<&HashMap<String, Vec<crate::route::HeadlessRule>>>,
    ) -> bool {
        if !self.non_dest_match(ctx) {
            return self.invert;
        }
        let has_dom = !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty()
            || self.rule_sets_have_domain(rule_sets);
        let has_addr = self.has_address_filter(rule_sets);
        let dest_hit = match (has_dom, has_addr) {
            (false, false) => self.rule_set.is_empty(),
            (true, false) => self.domain_hit(ctx, rule_sets),
            (false, true) => self.ip_hit(ips, rule_sets),
            (true, true) => self.domain_hit(ctx, rule_sets) || self.ip_hit(ips, rule_sets),
        };
        dest_hit ^ self.invert
    }
}

fn match_suffix(host: &str, suf: &str) -> bool {
    if suf.starts_with('.') {
        host.ends_with(suf)
    } else {
        host == suf
            || (host.len() > suf.len()
                && host.ends_with(suf)
                && host.as_bytes()[host.len() - suf.len() - 1] == b'.')
    }
}

#[derive(Default)]
struct RejectThrottle {
    timestamps: VecDeque<Instant>,
}

impl RejectThrottle {
    /// Upstream sing-box reject throttling: after 50 rejects within 30s,
    /// subsequent rejections drop instead of sending REFUSED until the window clears.
    fn record_and_should_drop(&mut self) -> bool {
        let now = Instant::now();
        while let Some(&front) = self.timestamps.front() {
            if now.saturating_duration_since(front) >= REJECT_THROTTLE_WINDOW {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= REJECT_THROTTLE_LIMIT {
            self.timestamps.pop_front();
            self.timestamps.push_back(now);
            true
        } else {
            self.timestamps.push_back(now);
            false
        }
    }
}

enum DnsRuleAction {
    Route {
        server_idx: usize,
        strategy: Option<String>,
        disable_cache: bool,
        rewrite_ttl: Option<u32>,
        client_subnet: Option<ClientSubnet>,
    },
    Reject {
        method: RejectMethod,
        no_drop: bool,
        throttle: Mutex<RejectThrottle>,
    },
    Predefined(PredefinedResponse),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectMethod {
    Default,
    Drop,
}

struct PredefinedResponse {
    rcode: u8,
    answer: Vec<PredefinedRecord>,
    ns: Vec<PredefinedRecord>,
    extra: Vec<PredefinedRecord>,
}

struct PredefinedRecord {
    name: String,
    ttl: u32,
    rclass: u16,
    rtype: u16,
    rdata: Vec<u8>,
    ip: Option<IpAddr>,
}

/// Upstream `sing-box 1.14.11` `fakeip_address["fakeip_metadata"]` wire layout:
/// 4 length-prefixed (`u16_be`) segments:
/// 1. `inet4_range`: `00 05 <ipv4:4B> <pfx:1B>` or unset `00 01 ff`
/// 2. `inet6_range`: `00 11 <ipv6:16B> <pfx:1B>` or unset `00 01 ff`
/// 3. `last_v4`: `00 04 <ipv4:4B>` or unset `00 00`
/// 4. `last_v6`: `00 10 <ipv6:16B>` or unset `00 00`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FakeIpMetadata {
    pub inet4_range: Option<(Ipv4Addr, u8)>,
    pub inet6_range: Option<(Ipv6Addr, u8)>,
    pub last_v4: Option<Ipv4Addr>,
    pub last_v6: Option<Ipv6Addr>,
}

impl FakeIpMetadata {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(50);
        // 1. inet4_range
        if let Some((ip, pfx)) = self.inet4_range {
            out.extend_from_slice(&5u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            out.push(pfx);
        } else {
            // Go netip.Prefix{}.MarshalBinary() == [0xff]
            out.extend_from_slice(&1u16.to_be_bytes());
            out.push(0xff);
        }
        // 2. inet6_range
        if let Some((ip, pfx)) = self.inet6_range {
            out.extend_from_slice(&17u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
            out.push(pfx);
        } else {
            out.extend_from_slice(&1u16.to_be_bytes());
            out.push(0xff);
        }
        // 3. last_v4
        if let Some(ip) = self.last_v4 {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        // 4. last_v6
        if let Some(ip) = self.last_v6 {
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let read_seg = |p: &mut usize| -> Result<&[u8]> {
            if *p + 2 > bytes.len() {
                return Err(anyhow!("fakeip_metadata: truncated segment length"));
            }
            let len = u16::from_be_bytes([bytes[*p], bytes[*p + 1]]) as usize;
            *p += 2;
            if *p + len > bytes.len() {
                return Err(anyhow!("fakeip_metadata: truncated segment payload"));
            }
            let seg = &bytes[*p..*p + len];
            *p += len;
            Ok(seg)
        };
        let s4 = read_seg(&mut pos)?;
        let inet4_range = match s4.len() {
            5 => Some((Ipv4Addr::new(s4[0], s4[1], s4[2], s4[3]), s4[4])),
            0 => None,
            1 if s4[0] == 0xff => None,
            other => return Err(anyhow!("fakeip_metadata: invalid inet4_range len {other}")),
        };
        let s6 = read_seg(&mut pos)?;
        let inet6_range = match s6.len() {
            17 => {
                let oct: [u8; 16] = s6[..16].try_into().unwrap();
                Some((Ipv6Addr::from(oct), s6[16]))
            }
            0 => None,
            1 if s6[0] == 0xff => None,
            other => return Err(anyhow!("fakeip_metadata: invalid inet6_range len {other}")),
        };
        let lv4 = read_seg(&mut pos)?;
        let last_v4 = match lv4.len() {
            4 => Some(Ipv4Addr::new(lv4[0], lv4[1], lv4[2], lv4[3])),
            0 => None,
            other => return Err(anyhow!("fakeip_metadata: invalid last_v4 len {other}")),
        };
        let lv6 = read_seg(&mut pos)?;
        let last_v6 = match lv6.len() {
            16 => {
                let oct: [u8; 16] = lv6.try_into().unwrap();
                Some(Ipv6Addr::from(oct))
            }
            0 => None,
            other => return Err(anyhow!("fakeip_metadata: invalid last_v6 len {other}")),
        };
        Ok(Self {
            inet4_range,
            inet6_range,
            last_v4,
            last_v6,
        })
    }

    pub(crate) fn has_ranges(&self) -> bool {
        self.inet4_range.is_some() || self.inet6_range.is_some()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FakeIpSnapshot {
    pub metadata: FakeIpMetadata,
    pub v4: Vec<(String, Ipv4Addr)>,
    pub v6: Vec<(String, Ipv6Addr)>,
}

struct FakeIpPool {
    net: u32,
    pfx: u8,
    mask: u32,
    first_host: u32,
    last_host: u32,
    state: Mutex<FakeIpState>,
}

struct FakeIpState {
    forward: HashMap<String, Ipv4Addr>,
    reverse: HashMap<Ipv4Addr, String>,
    /// LRU eviction order: (use-seq, host) entries, refreshed on
    /// allocate-hit and on reverse lookup (actual connection use),
    /// so a mapping still in use is not evicted and its address
    /// reassigned to another domain (misrouting). Stale entries
    /// (seq != last_use[host]) are skipped at eviction and the
    /// deque is compacted when it grows past 2x cap.
    order: std::collections::VecDeque<(u64, String)>,
    last_use: HashMap<String, u64>,
    use_seq: u64,
    /// Upstream cursor (`last_assigned`): initialized to `net + 1` (`first_host`),
    /// incremented before assigning so the first allocated IP is `net + 2`
    /// (e.g. `198.18.0.2`), matching `sing-box v1.14.11`.
    last_assigned: u32,
}

const FAKEIP_MAX_ENTRIES: usize = 65536;

impl FakeIpPool {
    fn from_cidr(cidr: &str) -> Result<Self> {
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid fakeip inet4_range: {cidr}"))?;
        let ip: Ipv4Addr = ip_s.parse()?;
        let pfx: u32 = pfx_s.parse()?;
        if pfx > 30 {
            return Err(anyhow!(
                "invalid fakeip inet4_range prefix /{pfx} (must be <= 30): {cidr}"
            ));
        }
        let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
        let net = u32::from(ip) & mask;
        let broadcast = net | !mask;
        let (first_host, last_host) = (net.saturating_add(1), broadcast.saturating_sub(1));
        Ok(Self {
            net,
            pfx: pfx as u8,
            mask,
            first_host,
            last_host,
            state: Mutex::new(FakeIpState {
                forward: HashMap::new(),
                reverse: HashMap::new(),
                order: std::collections::VecDeque::new(),
                last_use: HashMap::new(),
                use_seq: 0,
                last_assigned: first_host,
            }),
        })
    }

    fn cidr(&self) -> (Ipv4Addr, u8) {
        (Ipv4Addr::from(self.net), self.pfx)
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.net
    }

    fn allocate(&self, host: &str) -> Result<Ipv4Addr> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if key.len() > 253 {
            return Err(anyhow!("fakeip: hostname too long"));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ip) = st.forward.get(&key) {
            Self::touch(&mut st, &key);
            return Ok(ip);
        }
        let total = (self.last_host as u64)
            .saturating_sub(self.first_host as u64)
            .saturating_add(1);
        if total == 0 {
            return Err(anyhow!("fakeip pool has no usable addresses"));
        }
        let cap = (total as usize).min(FAKEIP_MAX_ENTRIES);
        if st.forward.len() >= cap {
            // Evict least-recently-used and reuse its address.
            while let Some((seq, old)) = st.order.pop_front() {
                if st.last_use.get(&old) != Some(&seq) {
                    continue; // stale order entry, host used since
                }
                if let Some(ip) = st.forward.remove(&old) {
                    st.reverse.remove(&ip);
                    st.last_use.remove(&old);
                    st.forward.insert(key.clone(), ip);
                    st.reverse.insert(ip, key.clone());
                    Self::touch(&mut st, &key);
                    return Ok(ip);
                }
            }
        }
        let mut cand = if st.last_assigned >= self.last_host || st.last_assigned < self.first_host {
            self.first_host
        } else {
            st.last_assigned + 1
        };
        for _ in 0..total {
            let ip = Ipv4Addr::from(cand);
            if !st.reverse.contains_key(&ip) {
                st.forward.insert(key.clone(), ip);
                st.reverse.insert(ip, key.clone());
                Self::touch(&mut st, &key);
                st.last_assigned = cand;
                return Ok(ip);
            }
            cand = if cand >= self.last_host {
                self.first_host
            } else {
                cand + 1
            };
        }
        Err(anyhow!("fakeip pool exhausted"))
    }

    fn touch(st: &mut FakeIpState, key: &str) {
        st.use_seq = st.use_seq.wrapping_add(1);
        let seq = st.use_seq;
        st.last_use.insert(key.to_string(), seq);
        st.order.push_back((seq, key.to_string()));
        // Compact stale entries so refresh traffic cannot grow the
        // deque without bound.
        if st.order.len() > (st.forward.len() * 2).max(1024) {
            let last_use = &st.last_use;
            st.order
                .retain(|(seq, host)| last_use.get(host) == Some(seq));
        }
    }

    fn snapshot(&self) -> HashMap<String, String> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.forward
            .iter()
            .map(|(h, ip)| (h.clone(), ip.to_string()))
            .collect()
    }

    fn snapshot_typed(&self) -> (Vec<(String, Ipv4Addr)>, Ipv4Addr) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entries = st.forward.iter().map(|(h, &ip)| (h.clone(), ip)).collect();
        (entries, Ipv4Addr::from(st.last_assigned))
    }

    /// Restore persisted mappings that fall inside this pool and do not
    /// collide. Returns how many were restored.
    fn restore(&self, map: &HashMap<String, String>) -> usize {
        let parsed: Vec<(String, Ipv4Addr)> = map
            .iter()
            .filter_map(|(h, ip_s)| ip_s.parse::<Ipv4Addr>().ok().map(|ip| (h.clone(), ip)))
            .collect();
        self.restore_typed(&parsed, None)
    }

    fn restore_typed(
        &self,
        entries: &[(String, Ipv4Addr)],
        last_assigned: Option<Ipv4Addr>,
    ) -> usize {
        let mut restored = 0;
        let mut max_restored: Option<u32> = None;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (host, ip) in entries {
            let ip = *ip;
            if !self.contains(ip) || st.reverse.contains_key(&ip) {
                continue;
            }
            let key = host.trim_end_matches('.').to_ascii_lowercase();
            if st.forward.contains_key(&key) {
                continue;
            }
            st.forward.insert(key.clone(), ip);
            st.reverse.insert(ip, key.clone());
            Self::touch(&mut st, &key);
            let raw = u32::from(ip);
            max_restored = Some(max_restored.map_or(raw, |m| m.max(raw)));
            restored += 1;
        }
        if let Some(last) = last_assigned {
            if self.contains(last) {
                st.last_assigned = u32::from(last);
            }
        } else if let Some(max_ip) = max_restored {
            if max_ip > st.last_assigned {
                st.last_assigned = max_ip;
            }
        }
        restored
    }

    fn reset(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.forward.clear();
        st.reverse.clear();
        st.order.clear();
        st.last_use.clear();
        st.use_seq = 0;
        st.last_assigned = self.first_host;
    }

    fn reverse(&self, ip: Ipv4Addr) -> Option<String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let host = st.reverse.get(&ip).cloned()?;
        // Actual use (connection to the fake IP): refresh LRU so an
        // in-use mapping is the last to be evicted/reassigned.
        Self::touch(&mut st, &host);
        Some(host)
    }
}

struct FakeIpPoolV6 {
    net: u128,
    pfx: u8,
    mask: u128,
    first_host: u128,
    last_host: u128,
    state: Mutex<FakeIpStateV6>,
}

struct FakeIpStateV6 {
    forward: HashMap<String, Ipv6Addr>,
    reverse: HashMap<Ipv6Addr, String>,
    order: VecDeque<(u64, String)>,
    last_use: HashMap<String, u64>,
    use_seq: u64,
    /// Upstream cursor (`last_assigned`): initialized to `net + 1` (`first_host`),
    /// incremented before assigning so the first allocated IP is `net + 2`
    /// (e.g. `fc00::2`), matching `sing-box v1.14.11`.
    last_assigned: u128,
}

impl FakeIpPoolV6 {
    fn from_cidr(cidr: &str) -> Result<Self> {
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid fakeip inet6_range: {cidr}"))?;
        let ip: Ipv6Addr = ip_s
            .parse()
            .map_err(|e| anyhow!("invalid fakeip inet6_range IP '{cidr}': {e}"))?;
        let pfx: u32 = pfx_s
            .parse()
            .map_err(|e| anyhow!("invalid fakeip inet6_range prefix '{cidr}': {e}"))?;
        if pfx > 126 {
            return Err(anyhow!(
                "invalid fakeip inet6_range prefix /{pfx} (must be <= 126): {cidr}"
            ));
        }
        let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
        let net = u128::from(ip) & mask;
        let last = net | !mask;
        let (first_host, last_host) = (net.saturating_add(1), last.saturating_sub(1));
        Ok(Self {
            net,
            pfx: pfx as u8,
            mask,
            first_host,
            last_host,
            state: Mutex::new(FakeIpStateV6 {
                forward: HashMap::new(),
                reverse: HashMap::new(),
                order: VecDeque::new(),
                last_use: HashMap::new(),
                use_seq: 0,
                last_assigned: first_host,
            }),
        })
    }

    fn cidr(&self) -> (Ipv6Addr, u8) {
        (Ipv6Addr::from(self.net), self.pfx)
    }

    fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from(ip) & self.mask) == self.net
    }

    fn allocate(&self, host: &str) -> Result<Ipv6Addr> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if key.len() > 253 {
            return Err(anyhow!("fakeip: hostname too long"));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ip) = st.forward.get(&key) {
            Self::touch(&mut st, &key);
            return Ok(ip);
        }
        let total = self
            .last_host
            .saturating_sub(self.first_host)
            .saturating_add(1);
        if total == 0 {
            return Err(anyhow!("fakeip v6 pool has no usable addresses"));
        }
        let cap = (total.min(FAKEIP_MAX_ENTRIES as u128)) as usize;
        if st.forward.len() >= cap {
            while let Some((seq, old)) = st.order.pop_front() {
                if st.last_use.get(&old) != Some(&seq) {
                    continue;
                }
                if let Some(ip) = st.forward.remove(&old) {
                    st.reverse.remove(&ip);
                    st.last_use.remove(&old);
                    st.forward.insert(key.clone(), ip);
                    st.reverse.insert(ip, key.clone());
                    Self::touch(&mut st, &key);
                    return Ok(ip);
                }
            }
        }
        let max_scan = total.min(FAKEIP_MAX_ENTRIES as u128 + 1);
        let mut cand = if st.last_assigned >= self.last_host || st.last_assigned < self.first_host {
            self.first_host
        } else {
            st.last_assigned + 1
        };
        for _ in 0..max_scan {
            let ip = Ipv6Addr::from(cand);
            if !st.reverse.contains_key(&ip) {
                st.forward.insert(key.clone(), ip);
                st.reverse.insert(ip, key.clone());
                Self::touch(&mut st, &key);
                st.last_assigned = cand;
                return Ok(ip);
            }
            cand = if cand >= self.last_host {
                self.first_host
            } else {
                cand + 1
            };
        }
        Err(anyhow!("fakeip v6 pool exhausted"))
    }

    fn touch(st: &mut FakeIpStateV6, key: &str) {
        st.use_seq = st.use_seq.wrapping_add(1);
        let seq = st.use_seq;
        st.last_use.insert(key.to_string(), seq);
        st.order.push_back((seq, key.to_string()));
        if st.order.len() > (st.forward.len() * 2).max(1024) {
            let last_use = &st.last_use;
            st.order
                .retain(|(seq, host)| last_use.get(host) == Some(seq));
        }
    }

    fn snapshot_typed(&self) -> (Vec<(String, Ipv6Addr)>, Ipv6Addr) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entries = st.forward.iter().map(|(h, &ip)| (h.clone(), ip)).collect();
        (entries, Ipv6Addr::from(st.last_assigned))
    }

    fn restore_typed(
        &self,
        entries: &[(String, Ipv6Addr)],
        last_assigned: Option<Ipv6Addr>,
    ) -> usize {
        let mut restored = 0;
        let mut max_restored: Option<u128> = None;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (host, ip) in entries {
            let ip = *ip;
            if !self.contains(ip) || st.reverse.contains_key(&ip) {
                continue;
            }
            let key = host.trim_end_matches('.').to_ascii_lowercase();
            if st.forward.contains_key(&key) {
                continue;
            }
            st.forward.insert(key.clone(), ip);
            st.reverse.insert(ip, key.clone());
            Self::touch(&mut st, &key);
            let raw = u128::from(ip);
            max_restored = Some(max_restored.map_or(raw, |m| m.max(raw)));
            restored += 1;
        }
        if let Some(last) = last_assigned {
            if self.contains(last) {
                st.last_assigned = u128::from(last);
            }
        } else if let Some(max_ip) = max_restored {
            if max_ip > st.last_assigned {
                st.last_assigned = max_ip;
            }
        }
        restored
    }

    fn reset(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.forward.clear();
        st.reverse.clear();
        st.order.clear();
        st.last_use.clear();
        st.use_seq = 0;
        st.last_assigned = self.first_host;
    }

    fn reverse(&self, ip: Ipv6Addr) -> Option<String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let host = st.reverse.get(&ip).cloned()?;
        Self::touch(&mut st, &host);
        Some(host)
    }
}

const DNS_TOP_LEVEL_FIELDS: &[&str] = &[
    "servers",
    "rules",
    "final",
    "strategy",
    "disable_cache",
    "disable_expire",
    "independent_cache",
    "cache_capacity",
    "reverse_mapping",
    "client_subnet",
    "fakeip",
    "optimistic",
];

impl DnsClient {
    pub fn new(cfg: &Value) -> Result<Self> {
        let Some(dns_cfg) = cfg.get("dns") else {
            return Ok(Self::default_local());
        };
        if dns_cfg.is_null() {
            return Ok(Self::default_local());
        }
        let dns_obj = dns_cfg
            .as_object()
            .ok_or_else(|| anyhow!("dns config must be an object"))?;

        for k in dns_obj.keys() {
            if !DNS_TOP_LEVEL_FIELDS.contains(&k.as_str()) {
                return Err(anyhow!("dns: unknown field '{k}'"));
            }
        }

        let disable_cache = parse_opt_bool(dns_cfg, "disable_cache", "dns")?.unwrap_or(false);
        let disable_expire = parse_opt_bool(dns_cfg, "disable_expire", "dns")?.unwrap_or(false);
        let independent_cache =
            parse_opt_bool(dns_cfg, "independent_cache", "dns")?.unwrap_or(false);
        let reverse_mapping = parse_opt_bool(dns_cfg, "reverse_mapping", "dns")?.unwrap_or(false);
        if reverse_mapping {
            return Err(anyhow!("dns.reverse_mapping is not implemented"));
        }
        let optimistic = parse_opt_bool(dns_cfg, "optimistic", "dns")?.unwrap_or(false);
        if optimistic {
            return Err(anyhow!("dns.optimistic is not implemented"));
        }

        let cache_capacity = match dns_cfg.get("cache_capacity") {
            None | Some(Value::Null) => DEFAULT_CACHE_CAPACITY,
            Some(Value::Number(n)) => {
                let cap = n
                    .as_u64()
                    .ok_or_else(|| anyhow!("dns.cache_capacity must be a non-negative integer"))?;
                // Upstream sing-box ignores cache_capacity < 1024 and uses the default (4096).
                if cap < MIN_CACHE_CAPACITY as u64 {
                    DEFAULT_CACHE_CAPACITY
                } else {
                    usize::try_from(cap).unwrap_or(usize::MAX)
                }
            }
            Some(_) => return Err(anyhow!("dns.cache_capacity must be an integer")),
        };

        let client_subnet = parse_opt_client_subnet(dns_cfg, "client_subnet", "dns")?;

        // Parse global `dns.fakeip` block if present.
        let mut fakeip_enabled = true;
        let mut global_fakeip_v4: Option<&str> = None;
        let mut global_fakeip_v6: Option<&str> = None;
        if let Some(fval) = dns_cfg.get("fakeip") {
            if !fval.is_null() {
                let fobj = fval
                    .as_object()
                    .ok_or_else(|| anyhow!("dns.fakeip must be an object"))?;
                for k in fobj.keys() {
                    if !matches!(k.as_str(), "enabled" | "inet4_range" | "inet6_range") {
                        return Err(anyhow!("dns.fakeip: unknown field '{k}'"));
                    }
                }
                if let Some(en) = parse_opt_bool(fval, "enabled", "dns.fakeip")? {
                    fakeip_enabled = en;
                }
                if let Some(r4) = parse_opt_str(fval, "inet4_range", "dns.fakeip")? {
                    if !r4.is_empty() {
                        // Validate CIDR early even if no fakeip server uses it yet.
                        let _ = FakeIpPool::from_cidr(r4)?;
                        global_fakeip_v4 = Some(r4);
                    }
                }
                if let Some(r6) = parse_opt_str(fval, "inet6_range", "dns.fakeip")? {
                    if !r6.is_empty() {
                        let _ = FakeIpPoolV6::from_cidr(r6)?;
                        global_fakeip_v6 = Some(r6);
                    }
                }
            }
        }

        let mut servers = Vec::new();
        if let Some(svs_val) = dns_cfg.get("servers") {
            if !svs_val.is_null() {
                let svs = svs_val
                    .as_array()
                    .ok_or_else(|| anyhow!("dns.servers must be an array"))?;
                for sv in svs {
                    servers.push(parse_server(
                        sv,
                        fakeip_enabled,
                        global_fakeip_v4,
                        global_fakeip_v6,
                    )?);
                }
            }
        }

        let explicit_servers = !servers.is_empty();
        if servers.is_empty() {
            servers.push(DnsServer {
                tag: "local".into(),
                kind: ServerKind::Local,
                strategy: None,
                client_subnet: None,
                detour: None,
            });
        }

        let default_idx = if let Some(final_tag) =
            parse_opt_str(dns_cfg, "final", "dns")?.filter(|x| !x.is_empty())
        {
            if !explicit_servers {
                return Err(anyhow!("dns.final server '{final_tag}' not found"));
            }
            servers
                .iter()
                .position(|sv| sv.tag == final_tag)
                .ok_or_else(|| anyhow!("dns.final server '{final_tag}' not found"))?
        } else {
            servers
                .iter()
                .position(|sv| !matches!(sv.kind, ServerKind::FakeIp { .. }))
                .unwrap_or(0)
        };

        let default_strategy = parse_opt_str(dns_cfg, "strategy", "dns")?
            .filter(|x| !x.is_empty())
            .unwrap_or("prefer_ipv4")
            .to_ascii_lowercase();
        validate_strategy(&default_strategy)?;

        // Build tag -> index lookup for rule validation and reject duplicate tags.
        let mut server_idx_by_tag: HashMap<String, usize> = HashMap::new();
        if explicit_servers {
            for (i, sv) in servers.iter().enumerate() {
                if !sv.tag.is_empty() && server_idx_by_tag.insert(sv.tag.clone(), i).is_some() {
                    return Err(anyhow!("duplicate dns server tag '{}'", sv.tag));
                }
            }
        }

        let mut rules = Vec::new();
        if let Some(rules_val) = dns_cfg.get("rules") {
            if !rules_val.is_null() {
                let rarr = rules_val
                    .as_array()
                    .ok_or_else(|| anyhow!("dns.rules must be an array"))?;
                for rv in rarr {
                    rules.push(parse_dns_rule(rv, &server_idx_by_tag)?);
                }
            }
        }
        let has_query_type_rule = rules.iter().any(|r| r.matcher.uses_query_type());

        Ok(Self {
            servers,
            rules,
            has_query_type_rule,
            default_idx,
            default_strategy,
            client_subnet,
            cache: DnsCache::new(
                disable_cache,
                disable_expire,
                independent_cache,
                cache_capacity,
            ),
            rdrc: RdrcCache::new(),
            sem: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT)),
            waiters: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_WAITERS)),
            registry: std::sync::RwLock::new(None),
            rule_sets: std::sync::RwLock::new(None),
        })
    }

    fn default_local() -> Self {
        Self {
            servers: vec![DnsServer {
                tag: "local".into(),
                kind: ServerKind::Local,
                strategy: None,
                client_subnet: None,
                detour: None,
            }],
            rules: Vec::new(),
            has_query_type_rule: false,
            default_idx: 0,
            default_strategy: "prefer_ipv4".into(),
            client_subnet: None,
            cache: DnsCache::new(false, false, false, DEFAULT_CACHE_CAPACITY),
            rdrc: RdrcCache::new(),
            sem: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT)),
            waiters: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_WAITERS)),
            registry: std::sync::RwLock::new(None),
            rule_sets: std::sync::RwLock::new(None),
        }
    }

    /// Attach the shared router `rule_set` map so DNS rules can evaluate
    /// inline/local/remote `rule_set` entries without duplicating storage.
    pub(crate) fn attach_rule_sets(
        &self,
        sets: Arc<std::sync::RwLock<HashMap<String, Vec<crate::route::HeadlessRule>>>>,
    ) {
        *self.rule_sets.write().unwrap() = Some(sets);
    }

    /// Validate that every `rule_set` tag referenced by `dns.rules[]` exists
    /// in `known` (loud-fail on undefined `rule_set` tags).
    pub(crate) fn validate_rule_set_refs(
        &self,
        known: &std::collections::HashSet<String>,
    ) -> Result<()> {
        let mut refs = Vec::new();
        for r in &self.rules {
            r.matcher.collect_rule_sets(&mut refs);
        }
        for tag in refs {
            if !known.contains(&tag) {
                return Err(anyhow!("dns rule references undefined rule_set '{tag}'"));
            }
        }
        Ok(())
    }

    fn eval_rule_pre_match(&self, idx: usize, ctx: &DnsMatchContext<'_>) -> PreMatchResult {
        let sets_arc = self.rule_sets.read().unwrap().clone();
        match sets_arc {
            Some(arc) => {
                let guard = arc.read().unwrap();
                self.rules[idx].matcher.pre_match(ctx, Some(&guard))
            }
            None => self.rules[idx].matcher.pre_match(ctx, None),
        }
    }

    fn eval_rule_response_ips(
        &self,
        idx: usize,
        ctx: &DnsMatchContext<'_>,
        ips: &[IpAddr],
    ) -> bool {
        let sets_arc = self.rule_sets.read().unwrap().clone();
        match sets_arc {
            Some(arc) => {
                let guard = arc.read().unwrap();
                self.rules[idx]
                    .matcher
                    .matches_with_ips(ctx, ips, Some(&guard))
            }
            None => self.rules[idx].matcher.matches_with_ips(ctx, ips, None),
        }
    }

    /// Attach the engine outbound registry so DNS servers configured with `detour`
    /// can dial their upstream transport through the specified outbound.
    pub fn attach_registry(&self, reg: crate::core::Registry) {
        *self.registry.write().unwrap() = Some(reg);
    }

    /// True if the default DNS server is `local` (plaintext system resolver).
    #[allow(dead_code)]
    pub(crate) fn is_default_local(&self) -> bool {
        self.servers
            .get(self.default_idx)
            .is_some_and(|sv| matches!(sv.kind, ServerKind::Local))
    }

    fn is_direct_detour(&self, det_tag: &str) -> bool {
        if let Ok(guard) = self.registry.read() {
            if let Some(ref reg) = *guard {
                let mut cur_tag = det_tag.to_string();
                let mut visited = std::collections::HashSet::new();
                while visited.insert(cur_tag.clone()) {
                    let Ok(ob) = reg.get(&cur_tag) else {
                        break;
                    };
                    if ob.kind() == "direct" {
                        return true;
                    }
                    if matches!(ob.kind(), "selector" | "urltest") {
                        if let Some(now) = ob.group_now() {
                            cur_tag = now;
                            continue;
                        }
                    }
                    return false;
                }
            }
        }
        det_tag == "direct"
    }

    /// True if the default DNS server is safe for `warp-dual` without physical NIC leakage:
    /// either pure in-memory (`hosts`/`fakeip`/`rcode`) or explicitly detoured through
    /// this WARP outbound (`warp_tag` or its inner `wg_tag`).
    pub(crate) fn is_default_tunnel_safe_for(&self, warp_tag: &str, wg_tag: &str) -> bool {
        let Some(sv) = self.servers.get(self.default_idx) else {
            return false;
        };
        match sv.kind {
            ServerKind::Hosts(_) | ServerKind::FakeIp { .. } => true,
            ServerKind::Local => false,
            _ => sv
                .detour
                .as_deref()
                .is_some_and(|d| d == warp_tag || d == wg_tag),
        }
    }

    /// Enforce tunnel-only DNS isolation (Leak Surfaces 4 & 6):
    /// when `forbid_local_fallback` is true (`EgressConstraint::TunnelOnly`), forbid
    /// `ServerKind::Local` and any network DNS server lacking a non-direct `detour`.
    fn check_tunnel_dns_server(&self, sv: &DnsServer, forbid_local_fallback: bool) -> Result<()> {
        if !forbid_local_fallback {
            return Ok(());
        }
        match sv.kind {
            ServerKind::Local => Err(anyhow!(
                "dns server '{}' (type=local) is forbidden under TunnelOnly egress constraint (plaintext DNS leak blocked)",
                sv.tag
            )),
            ServerKind::Hosts(_) | ServerKind::FakeIp { .. } => Ok(()),
            _ => match sv.detour.as_deref() {
                Some(det) if !self.is_direct_detour(det) => Ok(()),
                Some(det) => Err(anyhow!(
                    "dns server '{}' detours via direct outbound '{det}' which is forbidden under TunnelOnly egress constraint",
                    sv.tag
                )),
                None => Err(anyhow!(
                    "dns server '{}' has no detour and is forbidden under TunnelOnly egress constraint (physical NIC DNS leak blocked)",
                    sv.tag
                )),
            },
        }
    }

    /// Resolve a `DnsServer`'s configured `detour` outbound from the attached registry.
    /// Fail-closed: if `detour` is configured but registry/outbound is missing, return Err.
    fn resolve_detour(&self, sv: &DnsServer) -> Result<Option<(String, crate::core::OutboundRef)>> {
        let Some(ref det_tag) = sv.detour else {
            return Ok(None);
        };
        let reg_guard = self.registry.read().unwrap();
        let reg = reg_guard.as_ref().ok_or_else(|| {
            anyhow!(
                "dns server '{}' requires detour '{}' but outbound registry is not attached",
                sv.tag,
                det_tag
            )
        })?;
        let ob = reg.get(det_tag).map_err(|e| {
            anyhow!(
                "dns server '{}' detour outbound '{}' unavailable: {e}",
                sv.tag,
                det_tag
            )
        })?;
        Ok(Some((det_tag.clone(), ob)))
    }

    async fn acquire_permit(&self, what: &str) -> Result<tokio::sync::OwnedSemaphorePermit> {
        // Admission first (fail fast only past DNS_MAX_WAITERS),
        // then queue up to 1s for a slot: a legitimate burst
        // (page load / app start resolving many hosts) queues
        // instead of failing instantly and relying on client
        // retry. Always go through the semaphore's FIFO acquire
        // -- never try_acquire, which would barge ahead of
        // already-queued waiters when a slot frees. When a slot
        // is free and nobody is queued, acquire returns at once.
        let _waiter = self
            .waiters
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("dns {what} concurrency limit exceeded"))?;
        tokio::time::timeout(Duration::from_secs(1), self.sem.clone().acquire_owned())
            .await
            .map_err(|_| anyhow!("dns {what} concurrency limit exceeded"))?
            .map_err(|_| anyhow!("dns {what} concurrency limit exceeded"))
    }

    pub fn default_strategy(&self) -> &str {
        &self.default_strategy
    }

    pub fn fakeip_snapshot(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for sv in &self.servers {
            if let ServerKind::FakeIp { v4: Some(pool), .. } = &sv.kind {
                out.extend(pool.snapshot());
            }
        }
        out
    }

    pub fn restore_fakeip(&self, map: &HashMap<String, String>) -> usize {
        let mut n = 0;
        for sv in &self.servers {
            if let ServerKind::FakeIp { v4: Some(pool), .. } = &sv.kind {
                n += pool.restore(map);
            }
        }
        n
    }

    pub(crate) fn has_fakeip_server(&self) -> bool {
        self.servers
            .iter()
            .any(|sv| matches!(&sv.kind, ServerKind::FakeIp { .. }))
    }

    pub(crate) fn fakeip_snapshot_typed(&self) -> FakeIpSnapshot {
        let mut snap = FakeIpSnapshot::default();
        for sv in &self.servers {
            if let ServerKind::FakeIp { v4, v6 } = &sv.kind {
                if let Some(pool) = v4 {
                    let (entries, last) = pool.snapshot_typed();
                    snap.metadata.inet4_range = Some(pool.cidr());
                    snap.metadata.last_v4 = Some(last);
                    snap.v4.extend(entries);
                }
                if let Some(pool) = v6 {
                    let (entries, last) = pool.snapshot_typed();
                    snap.metadata.inet6_range = Some(pool.cidr());
                    snap.metadata.last_v6 = Some(last);
                    snap.v6.extend(entries);
                }
            }
        }
        snap
    }

    /// Restore dual-stack FakeIP mappings & cursors from upstream bbolt format.
    /// If persisted `fakeip_metadata` specifies CIDR ranges that differ from the
    /// currently configured pools, performs an upstream `FakeIPReset` (clearing
    /// BOTH v4 and v6 pools and returning `(0, true)`).
    pub(crate) fn restore_fakeip_typed(&self, snap: &FakeIpSnapshot) -> (usize, bool) {
        let mut cur_v4: Option<(Ipv4Addr, u8)> = None;
        let mut cur_v6: Option<(Ipv6Addr, u8)> = None;
        for sv in &self.servers {
            if let ServerKind::FakeIp { v4, v6 } = &sv.kind {
                if let Some(p) = v4 {
                    cur_v4 = Some(p.cidr());
                }
                if let Some(p) = v6 {
                    cur_v6 = Some(p.cidr());
                }
            }
        }
        if cur_v4.is_none() && cur_v6.is_none() {
            return (0, false);
        }
        if snap.metadata.has_ranges()
            && (snap.metadata.inet4_range != cur_v4 || snap.metadata.inet6_range != cur_v6)
        {
            for sv in &self.servers {
                if let ServerKind::FakeIp { v4, v6 } = &sv.kind {
                    if let Some(p) = v4 {
                        p.reset();
                    }
                    if let Some(p) = v6 {
                        p.reset();
                    }
                }
            }
            return (0, true);
        }
        let mut n = 0;
        for sv in &self.servers {
            if let ServerKind::FakeIp { v4, v6 } = &sv.kind {
                if let Some(p) = v4 {
                    n += p.restore_typed(&snap.v4, snap.metadata.last_v4);
                }
                if let Some(p) = v6 {
                    n += p.restore_typed(&snap.v6, snap.metadata.last_v6);
                }
            }
        }
        (n, false)
    }

    /// Serialize the DNS response caches for `experimental.cache_file.store_dns` (legacy JSON helper).
    #[cfg(test)]
    pub(crate) fn dns_cache_snapshot_json(&self) -> Result<Value> {
        serde_json::to_value(self.cache.snapshot())
            .map_err(|e| anyhow!("cache_file: serialize dns cache: {e}"))
    }

    /// Restore DNS response caches persisted by legacy JSON format.
    #[cfg(test)]
    pub(crate) fn restore_dns_cache_json(&self, value: &Value) -> Result<usize> {
        let snap: PersistedDnsCache = serde_json::from_value(value.clone())
            .map_err(|e| anyhow!("cache_file: invalid dns cache snapshot: {e}"))?;
        self.cache.restore(&snap)
    }

    fn default_server_tag(&self) -> &str {
        self.servers
            .get(self.default_idx)
            .map(|s| s.tag.as_str())
            .unwrap_or("default")
    }

    /// Export DNS caches in upstream `sing-box 1.14.11` bbolt `dns_cache` wire format:
    /// `dns_cache/<tag[\x00ecs]>/<u16_be(qtype) || fqdn_dot> = i64_be(exp) || raw_wire`.
    ///
    /// Hard isolation gate: entries with non-empty `egress_scope` (WARP / detour
    /// scoped DNS) and entries with TTL == 0 are NEVER persisted to the shared bucket.
    pub(crate) fn dns_cache_snapshot_bbolt(&self) -> Vec<BboltDnsEntry> {
        if self.cache.disable_cache {
            return Vec::new();
        }
        let now_i = Instant::now();
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let default_tag = self.default_server_tag();
        let mut out = Vec::new();
        let mut seen: std::collections::HashSet<(Vec<u8>, Vec<u8>)> =
            std::collections::HashSet::new();

        // 1. Export standard RFC 1035 wire entries first (exact wire fidelity).
        {
            let guard = self.cache.wire.lock().unwrap_or_else(|e| e.into_inner());
            for (key, entry) in &guard.map {
                let (
                    server_key,
                    qtype,
                    qclass,
                    qname,
                    ecs,
                    rewrite_ttl,
                    _edns,
                    rd,
                    ad,
                    cd,
                    egress_scope,
                ) = key;
                // Hard WARP / egress isolation gate + standard IN/RD query filter.
                if !egress_scope.is_empty()
                    || *qclass != 1
                    || !*rd
                    || *ad
                    || *cd
                    || rewrite_ttl.is_some()
                    || entry.value.len() < 12
                {
                    continue;
                }
                if !self.cache.disable_expire && now_i >= entry.expires_at {
                    continue;
                }
                let remaining_secs = entry.expires_at.saturating_duration_since(now_i).as_secs();
                if remaining_secs == 0 && !self.cache.disable_expire {
                    continue;
                }
                let tag = if !entry.origin_server_tag.is_empty() {
                    entry.origin_server_tag.as_str()
                } else if !server_key.is_empty() {
                    server_key.as_str()
                } else {
                    default_tag
                };
                let ecs_str = ecs.as_ref().map(|e| e.to_cidr_string());
                let subbucket = format_dns_bbolt_subbucket(tag, ecs_str.as_deref());
                let bkey = format_dns_bbolt_key(*qtype, qname);
                if seen.insert((subbucket.clone(), bkey.clone())) {
                    let expire_unix_secs =
                        now_unix.saturating_add(remaining_secs.min(i32::MAX as u64) as i64);
                    out.push(BboltDnsEntry {
                        subbucket,
                        key: bkey,
                        expire_unix_secs,
                        wire: entry.value.clone(),
                    });
                }
            }
        }

        // 2. Synthesize minimal RFC 1035 wire entries for pure `lookup` cache hits
        //    not already covered by a wire entry.
        {
            let guard = self.cache.lookup.lock().unwrap_or_else(|e| e.into_inner());
            for (key, entry) in &guard.map {
                let (server_key, _strategy, host, ecs, rewrite_ttl, egress_scope) = key;
                if !egress_scope.is_empty() || rewrite_ttl.is_some() || entry.value.is_empty() {
                    continue;
                }
                if !self.cache.disable_expire && now_i >= entry.expires_at {
                    continue;
                }
                let remaining_secs = entry.expires_at.saturating_duration_since(now_i).as_secs();
                if remaining_secs == 0 && !self.cache.disable_expire {
                    continue;
                }
                let tag = if !entry.origin_server_tag.is_empty() {
                    entry.origin_server_tag.as_str()
                } else if !server_key.is_empty() {
                    server_key.as_str()
                } else {
                    default_tag
                };
                let ecs_str = ecs.as_ref().map(|e| e.to_cidr_string());
                let subbucket = format_dns_bbolt_subbucket(tag, ecs_str.as_deref());
                let ttl_u32 = remaining_secs.clamp(1, u32::MAX as u64) as u32;
                let expire_unix_secs =
                    now_unix.saturating_add(remaining_secs.min(i32::MAX as u64) as i64);

                for (qtype, fam_ips) in [
                    (
                        QTYPE_A,
                        entry
                            .value
                            .iter()
                            .copied()
                            .filter(|ip| ip.is_ipv4())
                            .collect::<Vec<_>>(),
                    ),
                    (
                        QTYPE_AAAA,
                        entry
                            .value
                            .iter()
                            .copied()
                            .filter(|ip| ip.is_ipv6())
                            .collect::<Vec<_>>(),
                    ),
                ] {
                    if fam_ips.is_empty() {
                        continue;
                    }
                    let bkey = format_dns_bbolt_key(qtype, host);
                    if !seen.insert((subbucket.clone(), bkey.clone())) {
                        continue;
                    }
                    if let Ok(q) = build_query(0, host, qtype) {
                        let wire =
                            build_synthetic_response_ttl(&q, q.len(), &fam_ips, qtype, ttl_u32);
                        out.push(BboltDnsEntry {
                            subbucket: subbucket.clone(),
                            key: bkey,
                            expire_unix_secs,
                            wire,
                        });
                    }
                }
            }
        }

        out
    }

    /// Restore upstream bbolt `dns_cache` entries into both `wire` and `lookup` caches.
    /// Malformed wire bytes, bad keys, or extreme timestamps are skipped without panicking.
    pub(crate) fn restore_dns_cache_bbolt(&self, entries: &[BboltDnsEntry]) -> usize {
        if self.cache.disable_cache || self.cache.capacity == 0 {
            return 0;
        }
        let now_unix = (unix_time_ms() / 1000).min(i64::MAX as u64) as i64;
        let mut restored = 0usize;

        // Collect A/AAAA answers per (server_tag, ecs, host) so dual-stack
        // lookup entries merge IPv4 + IPv6 cleanly.
        struct LookupMerge {
            server_tag: String,
            v4: Vec<IpAddr>,
            v6: Vec<IpAddr>,
            min_remaining: Duration,
            any_expired: bool,
        }
        let mut lookup_groups: HashMap<(String, Option<ClientSubnet>, String), LookupMerge> =
            HashMap::new();

        {
            let mut wguard = self.cache.wire.lock().unwrap_or_else(|e| e.into_inner());
            for entry in entries {
                if entry.key.len() < 3 || entry.wire.len() < 12 {
                    continue;
                }
                let (tag_bytes, ecs_opt) = match entry.subbucket.iter().position(|&b| b == 0) {
                    Some(pos) => (&entry.subbucket[..pos], Some(&entry.subbucket[pos + 1..])),
                    None => (entry.subbucket.as_slice(), None),
                };
                let Ok(server_tag) = std::str::from_utf8(tag_bytes) else {
                    continue;
                };
                if server_tag.is_empty() {
                    continue;
                }
                let ecs = match ecs_opt {
                    Some(eb) => {
                        let Ok(es) = std::str::from_utf8(eb) else {
                            continue;
                        };
                        match ClientSubnet::parse(es) {
                            Ok(parsed) => Some(parsed),
                            Err(_) => continue,
                        }
                    }
                    None => None,
                };
                let qtype = u16::from_be_bytes([entry.key[0], entry.key[1]]);
                let Ok(qname_raw) = std::str::from_utf8(&entry.key[2..]) else {
                    continue;
                };
                let host = qname_raw.trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() {
                    continue;
                }
                // Validate wire packet parses cleanly (no panic on malformed bytes).
                let Some((_rcode, wire_min_ttl)) =
                    extract_wire_response_rcode_and_min_ttl(&entry.wire)
                else {
                    continue;
                };

                let expired = entry.expire_unix_secs <= now_unix;
                if expired && !self.cache.disable_expire {
                    continue;
                }
                let rem_secs = entry
                    .expire_unix_secs
                    .saturating_sub(now_unix)
                    .clamp(0, i32::MAX as i64) as u64;
                let remaining = Duration::from_secs(rem_secs);
                let age = wire_min_ttl
                    .map(|orig| Duration::from_secs((orig as u64).saturating_sub(rem_secs)))
                    .unwrap_or(Duration::ZERO);

                let skey = self.cache.server_key(server_tag);
                let wkey: WireCacheKey = (
                    skey,
                    qtype,
                    1, // IN
                    host.clone(),
                    ecs.clone(),
                    None,
                    None,
                    true,  // RD
                    false, // AD
                    false, // CD
                    String::new(),
                );
                wguard.insert_restored_tagged(
                    wkey,
                    server_tag.to_string(),
                    entry.wire.clone(),
                    age,
                    remaining,
                    expired,
                    self.cache.capacity,
                );
                restored += 1;

                if qtype == QTYPE_A || qtype == QTYPE_AAAA {
                    if let Ok((ips, _)) = parse_response_with_ttl(&entry.wire) {
                        if !ips.is_empty() {
                            let gk = (server_tag.to_string(), ecs, host);
                            let grp = lookup_groups.entry(gk).or_insert_with(|| LookupMerge {
                                server_tag: server_tag.to_string(),
                                v4: Vec::new(),
                                v6: Vec::new(),
                                min_remaining: remaining,
                                any_expired: expired,
                            });
                            for ip in ips {
                                if ip.is_ipv4() && !grp.v4.contains(&ip) {
                                    grp.v4.push(ip);
                                } else if ip.is_ipv6() && !grp.v6.contains(&ip) {
                                    grp.v6.push(ip);
                                }
                            }
                            grp.min_remaining = grp.min_remaining.min(remaining);
                            grp.any_expired |= expired;
                        }
                    }
                }
            }
        }

        // Populate `lookup` cache from decoded A/AAAA wire answers.
        if !lookup_groups.is_empty() {
            let mut lguard = self.cache.lookup.lock().unwrap_or_else(|e| e.into_inner());
            for ((_tag, ecs, host), grp) in lookup_groups {
                let skey = self.cache.server_key(&grp.server_tag);
                if !grp.v4.is_empty() {
                    let k_v4: LookupCacheKey = (
                        skey.clone(),
                        "ipv4_only".to_string(),
                        host.clone(),
                        ecs.clone(),
                        None,
                        String::new(),
                    );
                    lguard.insert_restored_tagged(
                        k_v4,
                        grp.server_tag.clone(),
                        grp.v4.clone(),
                        Duration::ZERO,
                        grp.min_remaining,
                        grp.any_expired,
                        self.cache.capacity,
                    );
                }
                if !grp.v6.is_empty() {
                    let k_v6: LookupCacheKey = (
                        skey.clone(),
                        "ipv6_only".to_string(),
                        host.clone(),
                        ecs.clone(),
                        None,
                        String::new(),
                    );
                    lguard.insert_restored_tagged(
                        k_v6,
                        grp.server_tag.clone(),
                        grp.v6.clone(),
                        Duration::ZERO,
                        grp.min_remaining,
                        grp.any_expired,
                        self.cache.capacity,
                    );
                }
                let mut pref4 = grp.v4.clone();
                pref4.extend(grp.v6.iter().copied());
                if !pref4.is_empty() {
                    let k_p4: LookupCacheKey = (
                        skey.clone(),
                        "prefer_ipv4".to_string(),
                        host.clone(),
                        ecs.clone(),
                        None,
                        String::new(),
                    );
                    lguard.insert_restored_tagged(
                        k_p4,
                        grp.server_tag.clone(),
                        pref4,
                        Duration::ZERO,
                        grp.min_remaining,
                        grp.any_expired,
                        self.cache.capacity,
                    );
                }
                let mut pref6 = grp.v6.clone();
                pref6.extend(grp.v4.iter().copied());
                if !pref6.is_empty() {
                    let k_p6: LookupCacheKey = (
                        skey,
                        "prefer_ipv6".to_string(),
                        host,
                        ecs,
                        None,
                        String::new(),
                    );
                    lguard.insert_restored_tagged(
                        k_p6,
                        grp.server_tag,
                        pref6,
                        Duration::ZERO,
                        grp.min_remaining,
                        grp.any_expired,
                        self.cache.capacity,
                    );
                }
            }
        }

        restored
    }

    /// Enable DNS cache persistence notifications; subsequent inserts wake the saver.
    pub(crate) fn enable_cache_persistence(&self) {
        self.cache.enable_persistence();
    }

    pub(crate) fn configure_rdrc(&self, timeout: Duration, persist: bool) {
        self.rdrc.configure(timeout, persist);
        if persist {
            self.cache.enable_persistence();
        }
    }

    pub(crate) fn rdrc_snapshot_bbolt(&self) -> Vec<BboltRdrcEntry> {
        self.rdrc.snapshot_bbolt()
    }

    pub(crate) fn restore_rdrc_bbolt(&self, entries: &[BboltRdrcEntry]) -> usize {
        self.rdrc.restore_bbolt(entries)
    }

    pub(crate) fn cleanup_expired_rdrc(&self) -> usize {
        self.rdrc.cleanup_expired()
    }

    fn rdrc_scope_for_server(sv: &DnsServer, egress_scope: &str) -> String {
        match &sv.detour {
            Some(det) if !egress_scope.is_empty() => format!("detour:{det}|{egress_scope}"),
            Some(det) => format!("detour:{det}"),
            None => egress_scope.to_string(),
        }
    }

    fn record_rdrc_rejection(
        &self,
        server_tag: &str,
        qtype: u16,
        host: &str,
        egress_scope: &str,
    ) {
        if self.rdrc.record_rejected(server_tag, qtype, host, egress_scope) {
            self.cache.mark_dirty();
        }
    }

    pub(crate) fn dns_cache_generation(&self) -> u64 {
        self.cache.persist_generation.load(Ordering::SeqCst)
    }

    /// Wait until the DNS cache generation moves past `last`.
    pub(crate) async fn wait_dns_cache_generation(&self, last: u64) -> u64 {
        loop {
            let notified = self.cache.persist_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let current = self.cache.persist_generation.load(Ordering::SeqCst);
            if current != last {
                return current;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn seed_lookup_cache_for_test(&self, host: &str, ips: Vec<IpAddr>, ttl_secs: u32) {
        let key: LookupCacheKey = (
            String::new(),
            self.default_strategy.clone(),
            host.to_string(),
            None,
            None,
            String::new(),
        );
        self.cache
            .put_lookup_tagged(key, self.default_server_tag().to_string(), ips, ttl_secs);
    }

    #[cfg(test)]
    pub(crate) fn get_lookup_cache_for_test(&self, host: &str) -> Option<Vec<IpAddr>> {
        let key: LookupCacheKey = (
            String::new(),
            self.default_strategy.clone(),
            host.to_string(),
            None,
            None,
            String::new(),
        );
        self.cache.get_lookup(&key)
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.lookup_ctx(host, None, "", None).await
    }

    /// Resolve `host` using an optional specific server tag and DNS strategy
    /// (`prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`; empty uses client default).
    pub async fn lookup_with(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_ctx(host, server_tag, strategy, None).await
    }

    /// Resolve `host` with optional server tag, strategy, and inbound tag context
    /// (for matching `dns.rules[].inbound`).
    pub async fn lookup_ctx(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
        inbound: Option<&str>,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_ctx_opts(host, server_tag, strategy, inbound, false)
            .await
    }

    /// Resolve `host` carrying a [`crate::core::DialContext`] so egress scope,
    /// cache isolation, and security level are preserved.
    pub async fn lookup_with_constraint(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
        ctx: &crate::core::DialContext,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_with_constraint_opts(host, server_tag, strategy, ctx, false)
            .await
    }

    /// Resolve `host` carrying a [`crate::core::DialContext`] and explicit `disable_cache`.
    pub async fn lookup_with_constraint_opts(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
        ctx: &crate::core::DialContext,
        caller_disable_cache: bool,
    ) -> Result<Vec<IpAddr>> {
        let scope = if ctx.is_bootstrap {
            format!("bootstrap|{}", ctx.constraint.cache_scope())
        } else {
            ctx.constraint.cache_scope()
        };
        let forbid_local_fallback = ctx.constraint.is_tunnel_only();
        // Bootstrap lookups maintain their own isolated cache in `BootstrapResolver` and
        // must never read from or pollute `DnsClient.cache` (Leak Surface 5).
        let effective_disable_cache = caller_disable_cache || ctx.is_bootstrap;
        self.lookup_internal(
            host,
            server_tag,
            strategy,
            ctx.inbound_tag.as_deref(),
            effective_disable_cache,
            &scope,
            forbid_local_fallback,
        )
        .await
    }

    /// Resolve `host` with optional server tag, strategy, inbound tag context,
    /// and caller-requested `disable_cache` (used by route `resolve` action).
    pub async fn lookup_ctx_opts(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
        inbound: Option<&str>,
        caller_disable_cache: bool,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_internal(
            host,
            server_tag,
            strategy,
            inbound,
            caller_disable_cache,
            "",
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn lookup_internal(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
        inbound: Option<&str>,
        caller_disable_cache: bool,
        egress_scope: &str,
        forbid_local_fallback: bool,
    ) -> Result<Vec<IpAddr>> {
        let _permit = self.acquire_permit("lookup").await?;
        let caller_strat = if strategy.is_empty() {
            None
        } else {
            validate_strategy(strategy)?;
            Some(strategy)
        };
        let fallback_strat = caller_strat.unwrap_or(self.default_strategy.as_str());

        if let Ok(ip) = host.parse::<IpAddr>() {
            return apply_strategy(vec![ip], fallback_strat, host);
        }

        let norm_host = host.trim_end_matches('.').to_ascii_lowercase();
        let is_onion = is_rfc7686_onion(&norm_host);

        // Explicit server_tag bypasses `dns.rules[]`; enforce RFC 7686 `.onion` refusal
        // so `.onion` queries can never leak to an upstream resolver.
        if let Some(tag) = server_tag.filter(|t| !t.is_empty()) {
            if is_onion {
                tracing::debug!(
                    host = %host,
                    server = %tag,
                    "RFC 7686: refusing .onion DNS lookup"
                );
                return Err(anyhow!(
                    "dns lookup refused for .onion domain '{host}' (RFC 7686 NXDOMAIN)"
                ));
            }
            let sv = self
                .servers
                .iter()
                .find(|sv| sv.tag == tag)
                .ok_or_else(|| anyhow!("dns server '{tag}' not found"))?;
            self.check_tunnel_dns_server(sv, forbid_local_fallback)?;
            let eff_strat = caller_strat
                .or(sv.strategy.as_deref())
                .unwrap_or(self.default_strategy.as_str());
            return self
                .lookup_on_server(
                    sv,
                    host,
                    &norm_host,
                    eff_strat,
                    caller_disable_cache,
                    None,
                    None,
                    egress_scope,
                    forbid_local_fallback,
                )
                .await;
        }

        // If any rule filters by `query_type` and strategy is dual-stack,
        // evaluate A and AAAA rule pipelines independently and combine results.
        let is_dual_stack = matches!(fallback_strat, "prefer_ipv4" | "prefer_ipv6");
        if self.has_query_type_rule && is_dual_stack {
            let (v4_res, v6_res) = tokio::join!(
                self.lookup_single_qtype(
                    host,
                    &norm_host,
                    QTYPE_A,
                    "ipv4_only",
                    inbound,
                    caller_disable_cache,
                    egress_scope,
                    forbid_local_fallback,
                ),
                self.lookup_single_qtype(
                    host,
                    &norm_host,
                    QTYPE_AAAA,
                    "ipv6_only",
                    inbound,
                    caller_disable_cache,
                    egress_scope,
                    forbid_local_fallback,
                )
            );
            let mut ips = Vec::new();
            let mut first_err = None;
            match v4_res {
                Ok(v4s) => {
                    for ip in v4s {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(e) => first_err = Some(e),
            }
            match v6_res {
                Ok(v6s) => {
                    for ip in v6s {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            return if ips.is_empty() {
                Err(first_err.unwrap_or_else(|| anyhow!("no A/AAAA records for {host}")))
            } else {
                apply_strategy(ips, fallback_strat, host)
            };
        }

        let qtype_hint = match fallback_strat {
            "ipv4_only" => Some(QTYPE_A),
            "ipv6_only" => Some(QTYPE_AAAA),
            _ => None,
        };
        let match_ctx = DnsMatchContext {
            domain: &norm_host,
            query_type: qtype_hint,
            inbound,
        };
        for idx in 0..self.rules.len() {
            let pre = self.eval_rule_pre_match(idx, &match_ctx);
            if pre == PreMatchResult::NoMatch {
                continue;
            }
            let rule = &self.rules[idx];
            let explicit_domain = rule.matcher.explicitly_targets_domain();
            if is_onion
                && !explicit_domain
                && !matches!(
                    rule.action,
                    DnsRuleAction::Reject { .. } | DnsRuleAction::Predefined(_)
                )
            {
                tracing::debug!(
                    host = %host,
                    "RFC 7686: refusing .onion DNS lookup (no explicit domain rule override)"
                );
                return Err(anyhow!(
                    "dns lookup refused for .onion domain '{host}' (RFC 7686 NXDOMAIN)"
                ));
            }
            if pre == PreMatchResult::MatchDirect {
                return self
                    .exec_lookup_action(
                        &rule.action,
                        host,
                        &norm_host,
                        caller_strat,
                        caller_disable_cache,
                        egress_scope,
                        forbid_local_fallback,
                    )
                    .await;
            }
            // MatchNeedsAddressFilter: check RDRC first (unless caching is disabled),
            // then query rule's server and filter returned IPs.
            let rdrc_info = if let DnsRuleAction::Route {
                server_idx,
                disable_cache: rule_disable_cache,
                ..
            } = &rule.action
            {
                if !(self.cache.disable_cache || caller_disable_cache || *rule_disable_cache) {
                    let sv = &self.servers[*server_idx];
                    let qt = qtype_hint.unwrap_or(QTYPE_A);
                    let scope = Self::rdrc_scope_for_server(sv, egress_scope);
                    if self.rdrc.is_rejected(&sv.tag, qt, &norm_host, &scope) {
                        tracing::debug!(
                            host = %norm_host,
                            server = %sv.tag,
                            "dns response rejected: cached (RDRC)"
                        );
                        continue;
                    }
                    Some((sv.tag.as_str(), qt, scope))
                } else {
                    None
                }
            } else {
                None
            };
            let res = self
                .exec_lookup_action_deferred(
                    &rule.action,
                    host,
                    &norm_host,
                    caller_strat,
                    caller_disable_cache,
                    egress_scope,
                    forbid_local_fallback,
                    true,
                )
                .await;
            let (ips, pending_cache) = match res {
                Ok(v) => v,
                Err(_) => (Vec::new(), None),
            };
            if self.eval_rule_response_ips(idx, &match_ctx, &ips) {
                if let Some((ckey, tag, ttl)) = pending_cache {
                    self.cache.put_lookup_tagged(ckey, tag, ips.clone(), ttl);
                }
                return if ips.is_empty() {
                    Err(anyhow!("dns address filter accepted empty result for {host}"))
                } else {
                    Ok(ips)
                };
            }
            if let Some((sv_tag, qt, scope)) = rdrc_info {
                self.record_rdrc_rejection(sv_tag, qt, &norm_host, &scope);
            }
        }
        if is_onion {
            tracing::debug!(host = %host, "RFC 7686: refusing .onion DNS lookup");
            return Err(anyhow!(
                "dns lookup refused for .onion domain '{host}' (RFC 7686 NXDOMAIN)"
            ));
        }

        self.lookup_default_servers(
            host,
            &norm_host,
            caller_strat,
            caller_disable_cache,
            egress_scope,
            forbid_local_fallback,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn lookup_single_qtype(
        &self,
        host: &str,
        norm_host: &str,
        qtype: u16,
        family_strat: &str,
        inbound: Option<&str>,
        caller_disable_cache: bool,
        egress_scope: &str,
        forbid_local_fallback: bool,
    ) -> Result<Vec<IpAddr>> {
        let is_onion = is_rfc7686_onion(norm_host);
        let match_ctx = DnsMatchContext {
            domain: norm_host,
            query_type: Some(qtype),
            inbound,
        };
        for idx in 0..self.rules.len() {
            let pre = self.eval_rule_pre_match(idx, &match_ctx);
            if pre == PreMatchResult::NoMatch {
                continue;
            }
            let rule = &self.rules[idx];
            let explicit_domain = rule.matcher.explicitly_targets_domain();
            if is_onion
                && !explicit_domain
                && !matches!(
                    rule.action,
                    DnsRuleAction::Reject { .. } | DnsRuleAction::Predefined(_)
                )
            {
                tracing::debug!(
                    host = %host,
                    qtype,
                    "RFC 7686: refusing .onion DNS lookup (no explicit domain rule override)"
                );
                return Err(anyhow!(
                    "dns lookup refused for .onion domain '{host}' (RFC 7686 NXDOMAIN)"
                ));
            }
            // If a matched route rule explicitly forces the opposite IP family, yield empty/error.
            if let DnsRuleAction::Route {
                strategy: Some(ref rstrat),
                ..
            } = rule.action
            {
                if (family_strat == "ipv4_only" && rstrat == "ipv6_only")
                    || (family_strat == "ipv6_only" && rstrat == "ipv4_only")
                {
                    return Err(anyhow!(
                        "dns rule strategy '{rstrat}' excludes {family_strat} for {host}"
                    ));
                }
            }
            if pre == PreMatchResult::MatchDirect {
                return self
                    .exec_lookup_action(
                        &rule.action,
                        host,
                        norm_host,
                        Some(family_strat),
                        caller_disable_cache,
                        egress_scope,
                        forbid_local_fallback,
                    )
                    .await;
            }
            let rdrc_info = if let DnsRuleAction::Route {
                server_idx,
                disable_cache: rule_disable_cache,
                ..
            } = &rule.action
            {
                if !(self.cache.disable_cache || caller_disable_cache || *rule_disable_cache) {
                    let sv = &self.servers[*server_idx];
                    let scope = Self::rdrc_scope_for_server(sv, egress_scope);
                    if self.rdrc.is_rejected(&sv.tag, qtype, norm_host, &scope) {
                        tracing::debug!(
                            host = %norm_host,
                            server = %sv.tag,
                            "dns response rejected: cached (RDRC)"
                        );
                        continue;
                    }
                    Some((sv.tag.as_str(), scope))
                } else {
                    None
                }
            } else {
                None
            };
            let res = self
                .exec_lookup_action_deferred(
                    &rule.action,
                    host,
                    norm_host,
                    Some(family_strat),
                    caller_disable_cache,
                    egress_scope,
                    forbid_local_fallback,
                    true,
                )
                .await;
            let (ips, pending_cache) = match res {
                Ok(v) => v,
                Err(_) => (Vec::new(), None),
            };
            if self.eval_rule_response_ips(idx, &match_ctx, &ips) {
                if let Some((ckey, tag, ttl)) = pending_cache {
                    self.cache.put_lookup_tagged(ckey, tag, ips.clone(), ttl);
                }
                return if ips.is_empty() {
                    Err(anyhow!("dns address filter accepted empty result for {host}"))
                } else {
                    Ok(ips)
                };
            }
            if let Some((sv_tag, scope)) = rdrc_info {
                self.record_rdrc_rejection(sv_tag, qtype, norm_host, &scope);
            }
        }
        if is_onion {
            tracing::debug!(host = %host, qtype, "RFC 7686: refusing .onion DNS lookup");
            return Err(anyhow!(
                "dns lookup refused for .onion domain '{host}' (RFC 7686 NXDOMAIN)"
            ));
        }
        self.lookup_default_servers(
            host,
            norm_host,
            Some(family_strat),
            caller_disable_cache,
            egress_scope,
            forbid_local_fallback,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_lookup_action(
        &self,
        action: &DnsRuleAction,
        host: &str,
        norm_host: &str,
        caller_strat: Option<&str>,
        caller_disable_cache: bool,
        egress_scope: &str,
        forbid_local_fallback: bool,
    ) -> Result<Vec<IpAddr>> {
        self.exec_lookup_action_deferred(
            action,
            host,
            norm_host,
            caller_strat,
            caller_disable_cache,
            egress_scope,
            forbid_local_fallback,
            false,
        )
        .await
        .map(|(ips, _)| ips)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_lookup_action_deferred(
        &self,
        action: &DnsRuleAction,
        host: &str,
        norm_host: &str,
        caller_strat: Option<&str>,
        caller_disable_cache: bool,
        egress_scope: &str,
        forbid_local_fallback: bool,
        defer_cache: bool,
    ) -> Result<(Vec<IpAddr>, Option<(LookupCacheKey, String, u32)>)> {
        match action {
            DnsRuleAction::Reject {
                method,
                no_drop,
                throttle,
            } => {
                let dropped = match method {
                    RejectMethod::Drop => true,
                    RejectMethod::Default => {
                        if *no_drop {
                            false
                        } else {
                            throttle
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record_and_should_drop()
                        }
                    }
                };
                let m = if dropped { "drop" } else { "refused" };
                Err(anyhow!("dns lookup rejected ({m}) for {host}"))
            }
            DnsRuleAction::Predefined(pred) => {
                if pred.rcode != RCODE_NOERROR {
                    return Err(anyhow!(
                        "dns predefined rule returned rcode={} for {host}",
                        pred.rcode
                    ));
                }
                let ips: Vec<IpAddr> = pred.answer.iter().filter_map(|rr| rr.ip).collect();
                let strat = caller_strat.unwrap_or(self.default_strategy.as_str());
                Ok((apply_strategy(ips, strat, host)?, None))
            }
            DnsRuleAction::Route {
                server_idx,
                strategy: rule_strat,
                disable_cache: rule_disable_cache,
                rewrite_ttl,
                client_subnet,
            } => {
                let sv = &self.servers[*server_idx];
                self.check_tunnel_dns_server(sv, forbid_local_fallback)?;
                // Caller family-specific strategy (e.g. ipv4_only/ipv6_only) applies
                // unless rule overrides; for bare `lookup()` caller_strat is None so
                // rule_strat -> server strategy -> default strategy takes effect.
                let eff_strat = match (caller_strat, rule_strat.as_deref()) {
                    (Some("ipv4_only"), _) => "ipv4_only",
                    (Some("ipv6_only"), _) => "ipv6_only",
                    (_, Some(rs)) => rs,
                    (Some(cs), None) => cs,
                    (None, None) => sv
                        .strategy
                        .as_deref()
                        .unwrap_or(self.default_strategy.as_str()),
                };
                self.lookup_on_server_inner(
                    sv,
                    host,
                    norm_host,
                    eff_strat,
                    caller_disable_cache || *rule_disable_cache,
                    *rewrite_ttl,
                    client_subnet.as_ref(),
                    egress_scope,
                    forbid_local_fallback,
                    defer_cache,
                )
                .await
            }
        }
    }

    async fn lookup_default_servers(
        &self,
        host: &str,
        norm_host: &str,
        caller_strat: Option<&str>,
        caller_disable_cache: bool,
        egress_scope: &str,
        forbid_local_fallback: bool,
    ) -> Result<Vec<IpAddr>> {
        let primary = &self.servers[self.default_idx];
        self.check_tunnel_dns_server(primary, forbid_local_fallback)?;
        let primary_strat = caller_strat
            .or(primary.strategy.as_deref())
            .unwrap_or(self.default_strategy.as_str());

        if matches!(primary.kind, ServerKind::FakeIp { .. }) {
            return self
                .lookup_on_server(
                    primary,
                    host,
                    norm_host,
                    primary_strat,
                    caller_disable_cache,
                    None,
                    None,
                    egress_scope,
                    forbid_local_fallback,
                )
                .await;
        }

        let mut last_err = match self
            .lookup_on_server(
                primary,
                host,
                norm_host,
                primary_strat,
                caller_disable_cache,
                None,
                None,
                egress_scope,
                forbid_local_fallback,
            )
            .await
        {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => anyhow!(
                "dns server '{}' returned no addresses for {host}",
                primary.tag
            ),
            Err(e) => e,
        };

        // Leak surface 6: never downgrade from a detoured or tunnel-constrained DNS server
        // to a lower-security (local or differently-detoured) fallback server.
        if primary.detour.is_some() || forbid_local_fallback {
            return Err(last_err);
        }

        for (i, sv) in self.servers.iter().enumerate() {
            if i == self.default_idx || matches!(sv.kind, ServerKind::FakeIp { .. }) {
                continue;
            }
            if sv.detour.is_some() {
                continue;
            }
            let strat = caller_strat
                .or(sv.strategy.as_deref())
                .unwrap_or(self.default_strategy.as_str());
            match self
                .lookup_on_server(
                    sv,
                    host,
                    norm_host,
                    strat,
                    caller_disable_cache,
                    None,
                    None,
                    egress_scope,
                    forbid_local_fallback,
                )
                .await
            {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => {
                    last_err = anyhow!("dns server '{}' returned no addresses for {host}", sv.tag);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn lookup_on_server(
        &self,
        sv: &DnsServer,
        host: &str,
        norm_host: &str,
        strategy: &str,
        disable_cache: bool,
        rewrite_ttl: Option<u32>,
        rule_ecs: Option<&ClientSubnet>,
        egress_scope: &str,
        forbid_direct: bool,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_on_server_inner(
            sv,
            host,
            norm_host,
            strategy,
            disable_cache,
            rewrite_ttl,
            rule_ecs,
            egress_scope,
            forbid_direct,
            false,
        )
        .await
        .map(|(ips, _)| ips)
    }

    #[allow(clippy::too_many_arguments)]
    async fn lookup_on_server_inner(
        &self,
        sv: &DnsServer,
        host: &str,
        norm_host: &str,
        strategy: &str,
        disable_cache: bool,
        rewrite_ttl: Option<u32>,
        rule_ecs: Option<&ClientSubnet>,
        egress_scope: &str,
        forbid_direct: bool,
        defer_cache: bool,
    ) -> Result<(Vec<IpAddr>, Option<(LookupCacheKey, String, u32)>)> {
        let eff_ecs = rule_ecs
            .or(sv.client_subnet.as_ref())
            .or(self.client_subnet.as_ref());
        let use_cache = !disable_cache && !matches!(sv.kind, ServerKind::FakeIp { .. });
        let effective_scope = match &sv.detour {
            Some(det) => format!("detour:{det}|{egress_scope}"),
            None => egress_scope.to_string(),
        };
        let cache_key = (
            self.cache.server_key(&sv.tag),
            strategy.to_string(),
            norm_host.to_string(),
            eff_ecs.cloned(),
            rewrite_ttl,
            effective_scope,
        );
        // When `defer_cache` is set (address-filter rule) and `independent_cache`
        // is false, do not read from the shared unkeyed cache (which may hold a
        // fallback server's accepted answer), and defer cache insertion until
        // after the address filter accepts the response.
        if use_cache && (!defer_cache || self.cache.independent_cache) {
            if let Some(cached) = self.cache.get_lookup(&cache_key) {
                return Ok((cached, None));
            }
        }

        let detour = self.resolve_detour(sv)?;
        let detour_ref = detour.as_ref().map(|(t, ob)| (t.as_str(), ob, forbid_direct));
        let (ips, upstream_ttl) = sv
            .query_with_strategy(host, strategy, eff_ecs, detour_ref)
            .await?;

        if use_cache && !ips.is_empty() {
            let ttl = rewrite_ttl
                .or(upstream_ttl)
                .unwrap_or(DEFAULT_CACHE_TTL_SECS);
            if defer_cache {
                return Ok((ips, Some((cache_key, sv.tag.clone(), ttl))));
            }
            self.cache
                .put_lookup_tagged(cache_key, sv.tag.clone(), ips.clone(), ttl);
        }
        Ok((ips, None))
    }

    /// Forward a raw DNS query packet through `dns.rules[]` (or default server)
    /// and return the raw DNS response wire bytes (preserving the query ID).
    pub async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
        self.exchange_ctx(query, None).await
    }

    /// Raw DNS wire exchange with optional inbound tag context for `dns.rules[].inbound`.
    pub async fn exchange_ctx(&self, query: &[u8], inbound: Option<&str>) -> Result<Vec<u8>> {
        let ctx = crate::core::DialContext {
            inbound_tag: inbound.map(str::to_string),
            ..Default::default()
        };
        self.exchange_with_constraint(query, &ctx).await
    }

    /// Raw DNS wire exchange carrying an explicit [`crate::core::DialContext`] (A-P2-3):
    /// - Enforces `check_tunnel_dns_server` under `TunnelOnly` (forbids `local` / undetoured / direct-detoured).
    /// - Includes both `sv.detour` and `ctx.constraint.cache_scope()` in `WireCacheKey` to prevent
    ///   cross-egress wire-cache contamination.
    /// - Bypasses `DnsClient.cache` when `ctx.is_bootstrap` is true.
    pub async fn exchange_with_constraint(
        &self,
        query: &[u8],
        ctx: &crate::core::DialContext,
    ) -> Result<Vec<u8>> {
        let _permit = self.acquire_permit("exchange").await?;
        if query.len() < 12 {
            return Err(anyhow!(
                "dns exchange: query too short ({} bytes)",
                query.len()
            ));
        }

        let (qname, qtype, qclass, q_end) = parse_dns_query_details(query)?;
        let inbound = ctx.inbound_tag.as_deref();
        let forbid_local_fallback = ctx.constraint.is_tunnel_only();
        let egress_scope = if ctx.is_bootstrap {
            format!("bootstrap|{}", ctx.constraint.cache_scope())
        } else {
            ctx.constraint.cache_scope()
        };

        let is_onion = is_rfc7686_onion(&qname);
        let match_ctx = DnsMatchContext {
            domain: &qname,
            query_type: Some(qtype),
            inbound,
        };
        for idx in 0..self.rules.len() {
            let pre = self.eval_rule_pre_match(idx, &match_ctx);
            if pre == PreMatchResult::NoMatch {
                continue;
            }
            let rule = &self.rules[idx];
            match &rule.action {
                DnsRuleAction::Reject {
                    method,
                    no_drop,
                    throttle,
                } => {
                    return match method {
                        RejectMethod::Default => {
                            let dropped = if *no_drop {
                                false
                            } else {
                                throttle
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_and_should_drop()
                            };
                            if dropped {
                                Err(anyhow!(
                                    "dns exchange rejected (drop: throttled) for {qname}"
                                ))
                            } else {
                                Ok(build_rcode_response(query, q_end, RCODE_REFUSED))
                            }
                        }
                        RejectMethod::Drop => {
                            Err(anyhow!("dns exchange rejected (drop) for {qname}"))
                        }
                    };
                }
                DnsRuleAction::Predefined(pred) => {
                    return Ok(build_predefined_response(query, q_end, &qname, pred));
                }
                DnsRuleAction::Route {
                    server_idx,
                    strategy: _,
                    disable_cache,
                    rewrite_ttl,
                    client_subnet,
                } => {
                    let explicit_domain = rule.matcher.explicitly_targets_domain();
                    if is_onion && !explicit_domain {
                        tracing::debug!(
                            qname = %qname,
                            "RFC 7686: returning NXDOMAIN for .onion DNS exchange (no explicit domain rule override)"
                        );
                        return Ok(build_rcode_response(query, q_end, RCODE_NXDOMAIN));
                    }
                    let sv = &self.servers[*server_idx];
                    let rdrc_scope = if pre == PreMatchResult::MatchNeedsAddressFilter
                        && !(self.cache.disable_cache || *disable_cache)
                    {
                        let scope = Self::rdrc_scope_for_server(sv, &egress_scope);
                        if self.rdrc.is_rejected(&sv.tag, qtype, &qname, &scope) {
                            tracing::debug!(
                                qname = %qname,
                                server = %sv.tag,
                                "dns response rejected: cached (RDRC)"
                            );
                            continue;
                        }
                        Some(scope)
                    } else {
                        None
                    };
                    let defer_cache = pre == PreMatchResult::MatchNeedsAddressFilter;
                    let (resp, pending_cache) = self
                        .exchange_on_server_inner(
                            sv,
                            query,
                            &qname,
                            qtype,
                            qclass,
                            q_end,
                            *disable_cache,
                            *rewrite_ttl,
                            client_subnet.as_ref(),
                            ctx,
                            forbid_local_fallback,
                            &egress_scope,
                            defer_cache,
                        )
                        .await?;
                    if pre == PreMatchResult::MatchDirect {
                        return Ok(resp);
                    }
                    let ips = parse_response(&resp).unwrap_or_default();
                    if self.eval_rule_response_ips(idx, &match_ctx, &ips) {
                        if let Some((wkey, tag, ttl)) = pending_cache {
                            self.cache.put_wire_tagged(wkey, tag, resp.clone(), ttl);
                        }
                        return Ok(resp);
                    }
                    if let Some(scope) = rdrc_scope {
                        self.record_rdrc_rejection(&sv.tag, qtype, &qname, &scope);
                    }
                }
            }
        }

        if is_onion {
            tracing::debug!(
                qname = %qname,
                "RFC 7686: returning NXDOMAIN for .onion DNS exchange"
            );
            return Ok(build_rcode_response(query, q_end, RCODE_NXDOMAIN));
        }
        let sv = &self.servers[self.default_idx];
        self.exchange_on_server(
            sv,
            query,
            &qname,
            qtype,
            qclass,
            q_end,
            false,
            None,
            None,
            ctx,
            forbid_local_fallback,
            &egress_scope,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_on_server(
        &self,
        sv: &DnsServer,
        query: &[u8],
        qname: &str,
        qtype: u16,
        qclass: u16,
        q_end: usize,
        rule_disable_cache: bool,
        rewrite_ttl: Option<u32>,
        rule_ecs: Option<&ClientSubnet>,
        ctx: &crate::core::DialContext,
        forbid_local_fallback: bool,
        egress_scope: &str,
    ) -> Result<Vec<u8>> {
        self.exchange_on_server_inner(
            sv,
            query,
            qname,
            qtype,
            qclass,
            q_end,
            rule_disable_cache,
            rewrite_ttl,
            rule_ecs,
            ctx,
            forbid_local_fallback,
            egress_scope,
            false,
        )
        .await
        .map(|(resp, _)| resp)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_on_server_inner(
        &self,
        sv: &DnsServer,
        query: &[u8],
        qname: &str,
        qtype: u16,
        qclass: u16,
        q_end: usize,
        rule_disable_cache: bool,
        rewrite_ttl: Option<u32>,
        rule_ecs: Option<&ClientSubnet>,
        ctx: &crate::core::DialContext,
        forbid_local_fallback: bool,
        egress_scope: &str,
        defer_cache: bool,
    ) -> Result<(Vec<u8>, Option<(WireCacheKey, String, u32)>)> {
        self.check_tunnel_dns_server(sv, forbid_local_fallback)?;

        let eff_ecs = rule_ecs
            .or(sv.client_subnet.as_ref())
            .or(self.client_subnet.as_ref());
        // DNS-01: only reuse a cached wire response when every query field
        // that can change the upstream answer is in the key. Queries with
        // client EDNS options (ECS/cookie/NSID/...), multiple questions, or
        // transfer/ANY qtypes bypass the cache in both directions.
        let edns = query_wire_cacheable(query, qtype);
        let use_cache = !rule_disable_cache
            && !ctx.is_bootstrap
            && edns.is_some()
            && !matches!(sv.kind, ServerKind::FakeIp { .. });
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let wire_scope = match &sv.detour {
            Some(det) if !egress_scope.is_empty() => format!("detour:{det}|{egress_scope}"),
            Some(det) => format!("detour:{det}"),
            None => egress_scope.to_string(),
        };
        let wire_key = (
            self.cache.server_key(&sv.tag),
            qtype,
            qclass,
            qname.to_string(),
            eff_ecs.cloned(),
            rewrite_ttl,
            edns.flatten(),
            flags & 0x0100 != 0, // RD
            flags & 0x0020 != 0, // AD
            flags & 0x0010 != 0, // CD
            wire_scope,
        );
        if use_cache && (!defer_cache || self.cache.independent_cache) {
            if let Some((mut cached, age)) = self.cache.get_wire(&wire_key) {
                if cached.len() >= 2 {
                    cached[0] = query[0];
                    cached[1] = query[1];
                }
                // Echo this client's question section (0x20 case) when the
                // cached question has the same wire length.
                if let Ok((_, _, _, cached_q_end)) = parse_dns_query_details(&cached) {
                    if cached_q_end == q_end && cached.len() >= q_end {
                        cached[12..q_end].copy_from_slice(&query[12..q_end]);
                    }
                }
                decrement_response_ttls(&mut cached, age.as_secs());
                return Ok((cached, None));
            }
        }

        let wire_query: std::borrow::Cow<'_, [u8]> = match eff_ecs {
            Some(ecs)
                if matches!(
                    sv.kind,
                    ServerKind::Udp { .. }
                        | ServerKind::Tcp { .. }
                        | ServerKind::Tls { .. }
                        | ServerKind::Https { .. }
                        | ServerKind::Quic { .. }
                        | ServerKind::H3 { .. }
                ) =>
            {
                std::borrow::Cow::Owned(append_ecs_to_query(query, ecs))
            }
            _ => std::borrow::Cow::Borrowed(query),
        };

        let detour = self.resolve_detour(sv)?;
        let detour_ref = detour
            .as_ref()
            .map(|(t, ob)| (t.as_str(), ob, forbid_local_fallback));
        let synth_ttl = rewrite_ttl.unwrap_or(DEFAULT_CACHE_TTL_SECS);
        let mut resp = match &sv.kind {
            ServerKind::Udp { host, port } => {
                let mut resp = query_udp(host, *port, &wire_query, detour_ref).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::Tcp { host, port } => {
                let mut resp = query_tcp(host, *port, &wire_query, detour_ref).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::Tls { host, port } => {
                let mut resp = query_tls(host, *port, &wire_query, detour_ref).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::Https {
                host,
                port,
                path,
                headers,
            } => {
                let mut resp =
                    query_https(host, *port, path, headers, &wire_query, detour_ref).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::Quic { host, port, tls } => {
                let target = resolve_server(host, *port).await?;
                let mut resp = crate::dns_quic::query_doq(target, host, tls, &wire_query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::H3 {
                host,
                port,
                path,
                headers,
                tls,
            } => {
                let mut resp = crate::dns_quic::query_doh3(
                    resolve_server(host, *port).await?,
                    host,
                    *port,
                    path,
                    headers,
                    tls,
                    &wire_query,
                )
                .await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                resp
            }
            ServerKind::FakeIp { v4, v6 } => match qtype {
                QTYPE_A => {
                    if let Some(pool4) = v4 {
                        let ip = pool4.allocate(&qname)?;
                        build_synthetic_response_ttl(
                            query,
                            q_end,
                            &[IpAddr::V4(ip)],
                            QTYPE_A,
                            synth_ttl,
                        )
                    } else {
                        build_synthetic_response_ttl(query, q_end, &[], QTYPE_A, synth_ttl)
                    }
                }
                QTYPE_AAAA => {
                    if let Some(pool6) = v6 {
                        let ip = pool6.allocate(&qname)?;
                        build_synthetic_response_ttl(
                            query,
                            q_end,
                            &[IpAddr::V6(ip)],
                            QTYPE_AAAA,
                            synth_ttl,
                        )
                    } else {
                        // Upstream behavior: when inet6_range is absent, AAAA returns empty NODATA.
                        build_synthetic_response_ttl(query, q_end, &[], QTYPE_AAAA, synth_ttl)
                    }
                }
                _ => build_synthetic_response_ttl(query, q_end, &[], qtype, synth_ttl),
            },
            ServerKind::Hosts(hosts) => match hosts.lookup(&qname) {
                Some(ips) => match qtype {
                    QTYPE_A => {
                        let v4s: Vec<IpAddr> =
                            ips.iter().copied().filter(|ip| ip.is_ipv4()).collect();
                        build_synthetic_response_ttl(query, q_end, &v4s, QTYPE_A, synth_ttl)
                    }
                    QTYPE_AAAA => {
                        let v6s: Vec<IpAddr> =
                            ips.iter().copied().filter(|ip| ip.is_ipv6()).collect();
                        build_synthetic_response_ttl(query, q_end, &v6s, QTYPE_AAAA, synth_ttl)
                    }
                    _ => build_synthetic_response_ttl(query, q_end, &[], qtype, synth_ttl),
                },
                None => build_rcode_response(query, q_end, RCODE_NXDOMAIN),
            },
            ServerKind::Local => match qtype {
                QTYPE_A => {
                    let ips = query_local(&qname).await?;
                    let v4s: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4()).collect();
                    build_synthetic_response_ttl(query, q_end, &v4s, QTYPE_A, synth_ttl)
                }
                QTYPE_AAAA => {
                    let ips = query_local(&qname).await?;
                    let v6s: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv6()).collect();
                    build_synthetic_response_ttl(query, q_end, &v6s, QTYPE_AAAA, synth_ttl)
                }
                _ => build_synthetic_response_ttl(query, q_end, &[], qtype, synth_ttl),
            },
        };

        if let Some(ttl) = rewrite_ttl {
            rewrite_response_ttl(&mut resp, ttl);
        }

        if use_cache {
            if let Some((rcode, min_ttl)) = extract_wire_response_rcode_and_min_ttl(&resp) {
                let truncated = resp.len() >= 3 && resp[2] & 0x02 != 0;
                // Never cache TC responses, and never invent a TTL for
                // negative/NODATA answers without an SOA-derived min TTL
                // (rewrite_ttl, when set, is the operator's explicit TTL).
                if rcode == RCODE_NOERROR as u16 && !truncated {
                    if let Some(ttl) = rewrite_ttl.or(min_ttl) {
                        if defer_cache {
                            return Ok((resp, Some((wire_key, sv.tag.clone(), ttl))));
                        }
                        self.cache
                            .put_wire_tagged(wire_key, sv.tag.clone(), resp.clone(), ttl);
                    }
                }
            }
        }

        Ok((resp, None))
    }

    pub fn reverse_fakeip(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => {
                for sv in &self.servers {
                    if let ServerKind::FakeIp { v4: Some(pool), .. } = &sv.kind {
                        if let Some(host) = pool.reverse(v4) {
                            return Some(host);
                        }
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                for sv in &self.servers {
                    if let ServerKind::FakeIp { v6: Some(pool), .. } = &sv.kind {
                        if let Some(host) = pool.reverse(v6) {
                            return Some(host);
                        }
                    }
                }
                None
            }
        }
    }

    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.servers.iter().any(|sv| match &sv.kind {
                ServerKind::FakeIp { v4: Some(pool), .. } => pool.contains(v4),
                _ => false,
            }),
            IpAddr::V6(v6) => self.servers.iter().any(|sv| match &sv.kind {
                ServerKind::FakeIp { v6: Some(pool), .. } => pool.contains(v6),
                _ => false,
            }),
        }
    }
}

impl DnsServer {
    async fn query_with_strategy(
        &self,
        host: &str,
        strategy: &str,
        ecs: Option<&ClientSubnet>,
        detour: Option<(&str, &crate::core::OutboundRef, bool)>,
    ) -> Result<(Vec<IpAddr>, Option<u32>)> {
        match &self.kind {
            ServerKind::Local => {
                let ips = query_local(host).await?;
                Ok((apply_strategy(ips, strategy, host)?, None))
            }
            ServerKind::Hosts(hosts) => {
                let ips = hosts
                    .lookup(host)
                    .ok_or_else(|| anyhow!("hosts server '{}' has no entry for {host}", self.tag))?
                    .to_vec();
                Ok((apply_strategy(ips, strategy, host)?, None))
            }
            ServerKind::FakeIp { v4, v6 } => match strategy {
                "ipv4_only" => {
                    let Some(pool4) = v4 else {
                        return Err(anyhow!(
                            "fakeip server '{}' has no inet4_range for ipv4_only ({host})",
                            self.tag
                        ));
                    };
                    Ok((vec![IpAddr::V4(pool4.allocate(host)?)], None))
                }
                "ipv6_only" => {
                    let Some(pool6) = v6 else {
                        return Err(anyhow!(
                            "fakeip server '{}' has no inet6_range for ipv6_only ({host})",
                            self.tag
                        ));
                    };
                    Ok((vec![IpAddr::V6(pool6.allocate(host)?)], None))
                }
                _ => {
                    let mut ips = Vec::new();
                    if let Some(pool4) = v4 {
                        ips.push(IpAddr::V4(pool4.allocate(host)?));
                    }
                    if let Some(pool6) = v6 {
                        ips.push(IpAddr::V6(pool6.allocate(host)?));
                    }
                    Ok((apply_strategy(ips, strategy, host)?, None))
                }
            },
            _ => match strategy {
                "ipv4_only" => {
                    let (ips, ttl) = self.query_qtype(host, QTYPE_A, ecs, detour).await?;
                    Ok((apply_strategy(ips, strategy, host)?, ttl))
                }
                "ipv6_only" => {
                    let (ips, ttl) = self.query_qtype(host, QTYPE_AAAA, ecs, detour).await?;
                    Ok((apply_strategy(ips, strategy, host)?, ttl))
                }
                _ => {
                    // Query A and AAAA concurrently and deduplicate.
                    let (a_res, aaaa_res) = tokio::join!(
                        self.query_qtype(host, QTYPE_A, ecs, detour),
                        self.query_qtype(host, QTYPE_AAAA, ecs, detour)
                    );
                    let mut ips = Vec::new();
                    let mut min_ttl: Option<u32> = None;
                    let mut first_err = None;
                    match a_res {
                        Ok((v4s, ttl)) => {
                            if let Some(t) = ttl {
                                min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
                            }
                            for ip in v4s {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                        Err(e) => first_err = Some(e),
                    }
                    match aaaa_res {
                        Ok((v6s, ttl)) => {
                            if let Some(t) = ttl {
                                min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
                            }
                            for ip in v6s {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                    if ips.is_empty() {
                        Err(first_err.unwrap_or_else(|| anyhow!("no A/AAAA records for {host}")))
                    } else {
                        Ok((apply_strategy(ips, strategy, host)?, min_ttl))
                    }
                }
            },
        }
    }

    async fn query_qtype(
        &self,
        host: &str,
        qtype: u16,
        ecs: Option<&ClientSubnet>,
        detour: Option<(&str, &crate::core::OutboundRef, bool)>,
    ) -> Result<(Vec<IpAddr>, Option<u32>)> {
        let id: u16 = rand::thread_rng().gen();
        let mut req = build_query(id, host, qtype)?;
        if let Some(cs) = ecs {
            req = append_ecs_to_query(&req, cs);
        }
        let resp = match &self.kind {
            ServerKind::Udp { host: s, port } => query_udp(s, *port, &req, detour).await?,
            ServerKind::Tcp { host: s, port } => query_tcp(s, *port, &req, detour).await?,
            ServerKind::Tls { host: s, port } => query_tls(s, *port, &req, detour).await?,
            ServerKind::Https {
                host: s,
                port,
                path,
                headers,
            } => query_https(s, *port, path, headers, &req, detour).await?,
            ServerKind::Quic { host: s, port, tls } => {
                let target = resolve_server(s, *port).await?;
                crate::dns_quic::query_doq(target, s, tls, &req).await?
            }
            ServerKind::H3 {
                host: s,
                port,
                path,
                headers,
                tls,
            } => {
                let target = resolve_server(s, *port).await?;
                crate::dns_quic::query_doh3(target, s, *port, path, headers, tls, &req).await?
            }
            ServerKind::Local | ServerKind::FakeIp { .. } | ServerKind::Hosts(_) => unreachable!(),
        };
        parse_response_with_ttl(&resp)
    }
}

// ============================================================================
// Strict JSON Parsing Helpers
// ============================================================================

fn parse_opt_bool(v: &Value, k: &str, ctx: &str) -> Result<Option<bool>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(anyhow!("{ctx}: field '{k}' must be a boolean")),
    }
}

fn parse_opt_str<'a>(v: &'a Value, k: &str, ctx: &str) -> Result<Option<&'a str>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(anyhow!("{ctx}: field '{k}' must be a string")),
    }
}

fn parse_opt_u16(v: &Value, k: &str, ctx: &str) -> Result<Option<u16>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let x = n
                .as_u64()
                .ok_or_else(|| anyhow!("{ctx}: field '{k}' must be a positive integer"))?;
            let p = u16::try_from(x)
                .map_err(|_| anyhow!("{ctx}: field '{k}' out of u16 range: {x}"))?;
            Ok(Some(p))
        }
        Some(_) => Err(anyhow!("{ctx}: field '{k}' must be an integer")),
    }
}

fn parse_opt_u32(v: &Value, k: &str, ctx: &str) -> Result<Option<u32>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let x = n
                .as_u64()
                .ok_or_else(|| anyhow!("{ctx}: field '{k}' must be a non-negative integer"))?;
            let val = u32::try_from(x)
                .map_err(|_| anyhow!("{ctx}: field '{k}' out of u32 range: {x}"))?;
            Ok(Some(val))
        }
        Some(_) => Err(anyhow!("{ctx}: field '{k}' must be an integer")),
    }
}

fn parse_str_list_strict(v: &Value, k: &str, ctx: &str) -> Result<Vec<String>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(x)) => Ok(vec![x.clone()]),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx}: field '{k}' entries must be strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(anyhow!(
            "{ctx}: field '{k}' must be a string or string array"
        )),
    }
}

fn parse_opt_client_subnet(v: &Value, k: &str, ctx: &str) -> Result<Option<ClientSubnet>> {
    match parse_opt_str(v, k, ctx)? {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(ClientSubnet::parse(raw)?)),
        _ => Ok(None),
    }
}

fn is_non_default_val(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Number(n) => n.as_u64() != Some(0),
    }
}

// ============================================================================
// Server config parsing (new and legacy sing-box formats)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum LegacyKind {
    Local,
    FakeIp,
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    H3,
}

struct LegacyAddress {
    kind: LegacyKind,
    label: &'static str,
    host: String,
    port: u16,
    path: Option<String>,
}

/// Shared legacy `address` parser for the builder (`parse_server`)
/// and `validate_config` (`validate_dns_section`), so the two
/// paths cannot drift on scheme whitelist, URL userinfo, or
/// host/port/path splitting (DNS-URL-USERINFO-01).
///
/// Policy: scheme-form addresses are URLs -- userinfo in the
/// authority (`https://user:pass@dns.example/dns-query`) is
/// accepted and ignored, only host[:port] (and the https/h3
/// path) is used. A bare `user@host` (no scheme) is not a URL
/// and rejects as an invalid host. Only https/h3 forms carry a
/// path; for every other form a `/` is part of the host field
/// and rejects. Unknown schemes (`udp://`, `foo://`) and the
/// unimplemented `dhcp`/`mdns`/`rcode` types reject here, on
/// both paths. Scheme matching is case-insensitive (RFC 3986).
fn parse_legacy_address(addr: &str, ctx: &str) -> Result<LegacyAddress> {
    let addr_low = addr.to_ascii_lowercase();
    if addr_low == "local" || addr_low == "fakeip" {
        let (kind, label) = if addr_low == "local" {
            (LegacyKind::Local, "local")
        } else {
            (LegacyKind::FakeIp, "fakeip")
        };
        return Ok(LegacyAddress {
            kind,
            label,
            host: String::new(),
            port: 0,
            path: None,
        });
    }
    let (kind, label, default_port, host_port, path) = if let Some((scheme, rest)) =
        addr.split_once("://")
    {
        let (kind, label, default_port, path_bearing) = match scheme.to_ascii_lowercase().as_str() {
            "https" => (LegacyKind::Https, "https", 443, true),
            "quic" => (LegacyKind::Quic, "quic", 853, false),
            "h3" | "http3" => (LegacyKind::H3, "h3", 443, true),
            "tls" => (LegacyKind::Tls, "tls", 853, false),
            "tcp" => (LegacyKind::Tcp, "tcp", 53, false),
            "dhcp" | "mdns" | "rcode" => {
                return Err(anyhow!(
                    "unsupported dns server type '{}'",
                    scheme.to_ascii_lowercase()
                ));
            }
            _ => {
                return Err(anyhow!(
                    "{ctx}: unsupported dns server address scheme in '{addr}'"
                ));
            }
        };
        let authority_end = rest.find('/').unwrap_or(rest.len());
        // URL authority: strip userinfo before host validation.
        let authority = match rest[..authority_end].rsplit_once('@') {
            Some((_, host_port)) => host_port,
            None => &rest[..authority_end],
        };
        let (host_port, path) = if path_bearing {
            let path = if authority_end < rest.len() {
                Some(rest[authority_end..].to_string())
            } else {
                None
            };
            (authority.to_string(), path)
        } else {
            // No path in this form: keep the tail attached so
            // the host check rejects it.
            (format!("{authority}{}", &rest[authority_end..]), None)
        };
        (kind, label, default_port, host_port, path)
    } else {
        (LegacyKind::Udp, "udp", 53, addr.to_string(), None)
    };
    let (host, port) = split_host_port(&host_port, default_port)
        .map_err(|e| anyhow!("{ctx}: invalid address '{addr}': {e}"))?;
    if !crate::core::is_valid_bare_host(&host) {
        return Err(anyhow!("{ctx}: server '{host}' is not a valid host"));
    }
    Ok(LegacyAddress {
        kind,
        label,
        host,
        port,
        path,
    })
}

const SERVER_COMMON_FIELDS: &[&str] = &[
    "tag",
    "type",
    "detour",
    "domain_resolver",
    "strategy",
    "client_subnet",
    "address_resolver",
    "address_strategy",
    "address_fallback_delay",
];

/// Remote-server `server`/`server_port` for the modern form,
/// with the legacy `address` form taking host/port from the
/// address. The fields are type/range-checked even on the
/// legacy form, where they are inert: a wrong-typed or
/// out-of-range `server_port` (e.g. 65536) must not slip past
/// as "unused" on any path. Modern form requires a non-empty
/// `server`; absent/null/0 `server_port` means the type
/// default (upstream zero-value semantics), never port 0.
fn parse_remote_server(
    v: &Value,
    ctx: &str,
    kind_label: &str,
    tag: &str,
    legacy: Option<&LegacyAddress>,
    default_port: u16,
) -> Result<(String, u16)> {
    let server_field = parse_opt_str(v, "server", ctx)?;
    let port_field = parse_opt_u16(v, "server_port", ctx)?;
    if let Some(legacy) = legacy {
        return Ok((legacy.host.clone(), legacy.port));
    }
    let host = server_field
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("dns {kind_label} server '{tag}' missing server"))?
        .to_string();
    let port = match port_field {
        None | Some(0) => default_port,
        Some(p) => p,
    };
    Ok((host, port))
}

/// https/h3 `path`: type-checked even when a legacy address
/// path wins over it; absent/null/empty means `/dns-query`
/// (upstream zero-value semantics).
fn parse_dns_path(v: &Value, ctx: &str, legacy: Option<&LegacyAddress>) -> Result<String> {
    let path_field = parse_opt_str(v, "path", ctx)?.filter(|p| !p.is_empty());
    if let Some(path) = legacy.and_then(|l| l.path.as_deref()) {
        return Ok(path.to_string());
    }
    Ok(path_field.unwrap_or("/dns-query").to_string())
}

fn parse_server(
    v: &Value,
    fakeip_enabled: bool,
    default_fakeip_v4: Option<&str>,
    default_fakeip_v6: Option<&str>,
) -> Result<DnsServer> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("dns server entry must be an object"))?;
    let tag = parse_opt_str(v, "tag", "dns server")?
        .unwrap_or("")
        .to_string();
    let ctx = if tag.is_empty() {
        "dns server".to_string()
    } else {
        format!("dns server '{tag}'")
    };

    // Determine server kind label and per-type extra allowed fields.
    enum ParsedKindTag {
        Local,
        FakeIp,
        Hosts,
        Udp,
        Tcp,
        Tls,
        Https,
        Quic,
        H3,
    }

    let is_legacy = parse_opt_str(v, "type", &ctx)?.is_none();
    let (kind_tag, kind_label, legacy) = if let Some(kind_str) = parse_opt_str(v, "type", &ctx)? {
        let kt = match kind_str {
            "local" => ParsedKindTag::Local,
            "fakeip" => ParsedKindTag::FakeIp,
            "hosts" => ParsedKindTag::Hosts,
            "udp" => ParsedKindTag::Udp,
            "tcp" => ParsedKindTag::Tcp,
            "tls" => ParsedKindTag::Tls,
            "https" => ParsedKindTag::Https,
            "quic" => ParsedKindTag::Quic,
            "h3" => ParsedKindTag::H3,
            other => return Err(anyhow!("unsupported dns server type '{other}'")),
        };
        (kt, kind_str, None)
    } else {
        let addr = parse_opt_str(v, "address", &ctx)?
            .filter(|a| !a.is_empty())
            .ok_or_else(|| anyhow!("{ctx} missing both type and address"))?;
        let legacy = parse_legacy_address(addr, &ctx)?;
        let kt = match legacy.kind {
            LegacyKind::Local => ParsedKindTag::Local,
            LegacyKind::FakeIp => ParsedKindTag::FakeIp,
            LegacyKind::Udp => ParsedKindTag::Udp,
            LegacyKind::Tcp => ParsedKindTag::Tcp,
            LegacyKind::Tls => ParsedKindTag::Tls,
            LegacyKind::Https => ParsedKindTag::Https,
            LegacyKind::Quic => ParsedKindTag::Quic,
            LegacyKind::H3 => ParsedKindTag::H3,
        };
        (kt, legacy.label, Some(legacy))
    };

    let extra_allowed: &[&str] = match kind_tag {
        ParsedKindTag::Local => &[],
        ParsedKindTag::FakeIp => &["inet4_range", "inet6_range"],
        ParsedKindTag::Hosts => &["predefined", "hosts_path", "path"],
        ParsedKindTag::Udp | ParsedKindTag::Tcp => &["server", "server_port"],
        ParsedKindTag::Tls => &["server", "server_port", "tls"],
        ParsedKindTag::Https => &["server", "server_port", "path", "headers", "tls"],
        ParsedKindTag::Quic => &["server", "server_port", "tls"],
        ParsedKindTag::H3 => &["server", "server_port", "path", "headers", "tls"],
    };

    for k in obj.keys() {
        let ks = k.as_str();
        let allowed = SERVER_COMMON_FIELDS.contains(&ks)
            || extra_allowed.contains(&ks)
            || (is_legacy && ks == "address");
        if !allowed {
            return Err(anyhow!("{ctx} (type '{kind_label}'): unknown field '{k}'"));
        }
    }

    // Parse `detour`: wired for udp/tcp/tls/https, loud-fail on local/fakeip/hosts/quic/h3.
    let detour = match obj.get("detour") {
        None | Some(Value::Null) => None,
        Some(fv) => {
            crate::validate::check_field_type(&ctx, "detour", fv, crate::validate::FieldType::Str)?;
            let d = fv.as_str().unwrap_or("");
            if d.is_empty() {
                None
            } else if matches!(
                kind_tag,
                ParsedKindTag::Udp
                    | ParsedKindTag::Tcp
                    | ParsedKindTag::Tls
                    | ParsedKindTag::Https
            ) {
                Some(d.to_string())
            } else {
                return Err(anyhow!(
                    "{ctx}: field 'detour' is not supported for dns server type '{kind_label}'"
                ));
            }
        }
    };

    // Reject unimplemented fields explicitly when present and non-default.
    for unimpl_field in [
        "domain_resolver",
        "tls",
        "address_resolver",
        "address_strategy",
        "address_fallback_delay",
    ] {
        // tls.* is wired for quic/h3 servers (parse_dns_tls); for other
        // kinds it remains an explicit not-implemented error.
        if unimpl_field == "tls" && matches!(kind_tag, ParsedKindTag::Quic | ParsedKindTag::H3) {
            continue;
        }
        if let Some(fv) = obj.get(unimpl_field) {
            // Type-check before the non-default gate: a default-like
            // wrong-typed value (tls: false, address_strategy: 0)
            // must not slip past as "unset".
            let ty = match unimpl_field {
                "address_strategy" | "address_fallback_delay" => crate::validate::FieldType::Str,
                "domain_resolver" | "address_resolver" => crate::validate::FieldType::StrOrObject,
                _ => crate::validate::FieldType::Object,
            };
            crate::validate::check_field_type(&ctx, unimpl_field, fv, ty)?;
            if is_non_default_val(fv) {
                return Err(anyhow!("{ctx}: field '{unimpl_field}' is not implemented"));
            }
        }
    }

    let strategy = match parse_opt_str(v, "strategy", &ctx)? {
        Some(st) if !st.is_empty() => {
            let low = st.to_ascii_lowercase();
            validate_strategy(&low)?;
            Some(low)
        }
        _ => None,
    };
    let client_subnet = parse_opt_client_subnet(v, "client_subnet", &ctx)?;

    let kind = match kind_tag {
        ParsedKindTag::Local => ServerKind::Local,
        ParsedKindTag::FakeIp => {
            if !fakeip_enabled {
                return Err(anyhow!(
                    "dns.fakeip is disabled (enabled: false); cannot initialize fakeip server '{tag}'"
                ));
            }
            let range4 = parse_opt_str(v, "inet4_range", &ctx)?
                .filter(|x| !x.is_empty())
                .or(default_fakeip_v4);
            let range6 = parse_opt_str(v, "inet6_range", &ctx)?
                .filter(|x| !x.is_empty())
                .or(default_fakeip_v6);
            if range4.is_none() && range6.is_none() {
                return Err(anyhow!(
                    "fakeip server '{tag}' requires at least one of inet4_range or inet6_range"
                ));
            }
            ServerKind::FakeIp {
                v4: range4.map(FakeIpPool::from_cidr).transpose()?.map(Box::new),
                v6: range6
                    .map(FakeIpPoolV6::from_cidr)
                    .transpose()?
                    .map(Box::new),
            }
        }
        ParsedKindTag::Hosts => ServerKind::Hosts(parse_hosts_server(v, &ctx)?),
        ParsedKindTag::Udp => {
            let (host, port) = parse_remote_server(v, &ctx, "udp", &tag, legacy.as_ref(), 53)?;
            ServerKind::Udp { host, port }
        }
        ParsedKindTag::Tcp => {
            let (host, port) = parse_remote_server(v, &ctx, "tcp", &tag, legacy.as_ref(), 53)?;
            ServerKind::Tcp { host, port }
        }
        ParsedKindTag::Tls => {
            let (host, port) = parse_remote_server(v, &ctx, "tls", &tag, legacy.as_ref(), 853)?;
            ServerKind::Tls { host, port }
        }
        ParsedKindTag::Https => {
            let headers = parse_https_headers(v, &ctx)?;
            let path = parse_dns_path(v, &ctx, legacy.as_ref())?;
            let (host, port) = parse_remote_server(v, &ctx, "https", &tag, legacy.as_ref(), 443)?;
            ServerKind::Https {
                host,
                port,
                path,
                headers,
            }
        }
        ParsedKindTag::Quic => {
            let tls = parse_dns_tls(v, &tag)?;
            let (host, port) = parse_remote_server(v, &ctx, "quic", &tag, legacy.as_ref(), 853)?;
            ServerKind::Quic { host, port, tls }
        }
        ParsedKindTag::H3 => {
            let headers = parse_https_headers(v, &ctx)?;
            let tls = parse_dns_tls(v, &tag)?;
            let path = parse_dns_path(v, &ctx, legacy.as_ref())?;
            let (host, port) = parse_remote_server(v, &ctx, "h3", &tag, legacy.as_ref(), 443)?;
            ServerKind::H3 {
                host,
                port,
                path,
                headers,
                tls,
            }
        }
    };

    // Server host must be a real bare host on every form (modern
    // `server`, legacy `address` incl. bracketed IPv6 whose inner
    // host is stored unbracketed): empty/bracketed/whitespace/
    // control hosts only fail at lookup time (HOST-WS-01 sweep).
    let server_host = match &kind {
        ServerKind::Udp { host, .. }
        | ServerKind::Tcp { host, .. }
        | ServerKind::Tls { host, .. }
        | ServerKind::Https { host, .. }
        | ServerKind::Quic { host, .. }
        | ServerKind::H3 { host, .. } => Some(host.as_str()),
        _ => None,
    };
    if let Some(host) = server_host {
        if !crate::core::is_valid_bare_host(host) {
            return Err(anyhow!("{ctx}: server '{host}' is not a valid host"));
        }
    }

    Ok(DnsServer {
        tag,
        kind,
        strategy,
        client_subnet,
        detour,
    })
}

/// `validate_config` entry point for the whole `dns` section:
/// run the builder's own shared parse (`DnsClient::new`) and
/// discard the client, so validate, Engine::new and check
/// cannot drift on completeness or value checks
/// (DNS-SERVER-SHAPE-02). That covers, per server type, the
/// required fields (`servers: [{}]`, a modern remote server
/// without `server`, a legacy entry without `address`, a
/// fakeip server without any range), `server_port`
/// type/range, type-specific fields (unknown/inert fields,
/// headers, path, tls, predefined/hosts_path), and the rest
/// of the section (top-level unknown fields, `fakeip` block,
/// `final` existence, `strategy`, duplicate tags, `rules`
/// required fields and server references). Constructing the
/// client also reads a hosts server's `hosts_path` exactly
/// like the Engine/check path already does.
pub(crate) fn validate_dns_section(cfg: &Value) -> Result<()> {
    let client = DnsClient::new(cfg)?;
    let mut known_rs: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(arr) = cfg
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(|x| x.as_array())
    {
        for rs in arr {
            if let Some(tag) = rs.get("tag").and_then(|t| t.as_str()).filter(|t| !t.is_empty()) {
                known_rs.insert(tag.to_string());
            }
        }
    }
    client.validate_rule_set_refs(&known_rs)?;
    Ok(())
}

fn parse_https_headers(v: &Value, ctx: &str) -> Result<Vec<(String, String)>> {
    let Some(hval) = v.get("headers") else {
        return Ok(Vec::new());
    };
    if hval.is_null() {
        return Ok(Vec::new());
    }
    let hobj = hval
        .as_object()
        .ok_or_else(|| anyhow!("{ctx}: field 'headers' must be an object"))?;
    let mut out = Vec::new();
    for (k, val) in hobj {
        if k.is_empty() || k.contains('\r') || k.contains('\n') || k.contains(':') {
            return Err(anyhow!("{ctx}: invalid HTTP header name '{k}'"));
        }
        match val {
            Value::String(s) => {
                if s.contains('\r') || s.contains('\n') {
                    return Err(anyhow!("{ctx}: invalid HTTP header value for '{k}'"));
                }
                out.push((k.clone(), s.clone()));
            }
            Value::Array(arr) => {
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| anyhow!("{ctx}: header '{k}' values must be strings"))?;
                    if s.contains('\r') || s.contains('\n') {
                        return Err(anyhow!("{ctx}: invalid HTTP header value for '{k}'"));
                    }
                    out.push((k.clone(), s.to_string()));
                }
            }
            _ => {
                return Err(anyhow!(
                    "{ctx}: header '{k}' value must be a string or string array"
                ))
            }
        }
    }
    Ok(out)
}

fn parse_hosts_server(v: &Value, ctx: &str) -> Result<HostsTable> {
    let mut entries: HashMap<String, Vec<IpAddr>> = HashMap::new();

    // Read `/etc/hosts`-format files from `hosts_path` (and `path` alias).
    // When neither is explicitly configured, default to `/etc/hosts` (missing default file = empty table).
    let has_explicit_path = v.get("hosts_path").is_some_and(|x| !x.is_null())
        || v.get("path").is_some_and(|x| !x.is_null());
    let mut paths = parse_str_list_strict(v, "hosts_path", ctx)?;
    paths.extend(parse_str_list_strict(v, "path", ctx)?);
    if !has_explicit_path {
        load_hosts_file_optional("/etc/hosts", &mut entries)?;
    } else {
        for p in paths {
            if !p.is_empty() {
                load_hosts_file(&p, &mut entries)?;
            }
        }
    }

    // Apply inline `predefined` map (overrides file entries for matching hostnames).
    if let Some(pval) = v.get("predefined") {
        if !pval.is_null() {
            let pobj = pval
                .as_object()
                .ok_or_else(|| anyhow!("{ctx}: 'predefined' must be an object"))?;
            for (domain, val) in pobj {
                let key = domain.trim_end_matches('.').to_ascii_lowercase();
                if key.is_empty() {
                    return Err(anyhow!("{ctx}: empty domain in predefined hosts"));
                }
                let raw_ips: Vec<&str> = match val {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => {
                        let mut list = Vec::with_capacity(a.len());
                        for item in a {
                            let s = item.as_str().ok_or_else(|| {
                                anyhow!("{ctx}: predefined '{domain}' IPs must be strings")
                            })?;
                            list.push(s);
                        }
                        list
                    }
                    _ => {
                        return Err(anyhow!(
                            "{ctx}: predefined '{domain}' must be an IP string or array"
                        ))
                    }
                };
                let mut ips = Vec::with_capacity(raw_ips.len());
                for ip_s in raw_ips {
                    let ip: IpAddr = ip_s.parse().map_err(|e| {
                        anyhow!("{ctx}: invalid IP '{ip_s}' for predefined '{domain}': {e}")
                    })?;
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                entries.insert(key, ips);
            }
        }
    }

    Ok(HostsTable { entries })
}

fn load_hosts_file(path: &str, out: &mut HashMap<String, Vec<IpAddr>>) -> Result<()> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("dns hosts: failed to read hosts_path '{path}': {e}"))?;
    parse_hosts_content(&content, out);
    Ok(())
}

fn load_hosts_file_optional(path: &str, out: &mut HashMap<String, Vec<IpAddr>>) -> Result<()> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            parse_hosts_content(&content, out);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!(
            "dns hosts: failed to read default hosts '{path}': {e}"
        )),
    }
}

fn parse_hosts_content(content: &str, out: &mut HashMap<String, Vec<IpAddr>>) {
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let mut parts = clean.split_whitespace();
        let Some(ip_tok) = parts.next() else {
            continue;
        };
        // Strip IPv6 zone/scope suffix (e.g. fe80::1%eth0) if present.
        let ip_clean = ip_tok.split('%').next().unwrap_or(ip_tok);
        let Ok(ip) = ip_clean.parse::<IpAddr>() else {
            continue;
        };
        for host_tok in parts {
            let key = host_tok.trim_end_matches('.').to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let list = out.entry(key).or_default();
            if !list.contains(&ip) {
                list.push(ip);
            }
        }
    }
}

// ============================================================================
// DNS Rules Config Parsing
// ============================================================================

const UNSUPPORTED_RULE_MATCHERS: &[&str] = &[
    "rule_set_ip_cidr_match_source",
    "geosite",
    "geoip",
    "clash_mode",
    "auth_user",
    "protocol",
    "network",
    "ip_version",
    "source_ip_cidr",
    "source_ip_is_private",
    "outbound",
    "port",
    "port_range",
    "source_port",
    "source_port_range",
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "user",
    "user_id",
    "wifi_ssid",
    "wifi_bssid",
    "network_type",
    "network_is_expensive",
    "network_is_constrained",
    "interface_address",
    "network_interface_address",
    "default_interface_address",
    "client",
    "address_limit",
    "match_response",
    "response_rcode",
    "response_answer",
    "response_ns",
    "response_extra",
];

const DEFAULT_MATCHER_FIELDS: &[&str] = &[
    "type",
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "query_type",
    "inbound",
    "rule_set",
    "rule_set_ip_cidr_accept_empty",
    "ip_cidr",
    "ip_is_private",
    "ip_accept_any",
    "invert",
];

const LOGICAL_MATCHER_FIELDS: &[&str] = &["type", "mode", "rules", "invert"];

fn parse_dns_rule(v: &Value, server_idx_by_tag: &HashMap<String, usize>) -> Result<DnsRule> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("dns rule must be an object"))?;

    // Parse action first so we know which action-specific keys are allowed.
    let action_name = parse_opt_str(v, "action", "dns rule")?;
    let (action, action_fields): (DnsRuleAction, &[&str]) = match action_name {
        None | Some("") | Some("route") => {
            let server_tag = parse_opt_str(v, "server", "dns rule")?
                .filter(|x| !x.is_empty())
                .ok_or_else(|| anyhow!("dns route rule missing 'server'"))?;
            let &server_idx = server_idx_by_tag
                .get(server_tag)
                .ok_or_else(|| anyhow!("dns rule references nonexistent server '{server_tag}'"))?;
            let strategy = match parse_opt_str(v, "strategy", "dns rule")? {
                Some(st) if !st.is_empty() => {
                    let low = st.to_ascii_lowercase();
                    validate_strategy(&low)?;
                    Some(low)
                }
                _ => None,
            };
            let disable_cache = parse_opt_bool(v, "disable_cache", "dns rule")?.unwrap_or(false);
            let rewrite_ttl = parse_opt_u32(v, "rewrite_ttl", "dns rule")?;
            let client_subnet = parse_opt_client_subnet(v, "client_subnet", "dns rule")?;
            (
                DnsRuleAction::Route {
                    server_idx,
                    strategy,
                    disable_cache,
                    rewrite_ttl,
                    client_subnet,
                },
                &[
                    "action",
                    "server",
                    "strategy",
                    "disable_cache",
                    "rewrite_ttl",
                    "client_subnet",
                ],
            )
        }
        Some("reject") => {
            let method = match parse_opt_str(v, "method", "dns reject rule")? {
                None | Some("") | Some("default") => RejectMethod::Default,
                Some("drop") => RejectMethod::Drop,
                Some(other) => return Err(anyhow!("unsupported dns reject method '{other}'")),
            };
            let no_drop = parse_opt_bool(v, "no_drop", "dns reject rule")?.unwrap_or(false);
            (
                DnsRuleAction::Reject {
                    method,
                    no_drop,
                    throttle: Mutex::new(RejectThrottle::default()),
                },
                &["action", "method", "no_drop"],
            )
        }
        Some("predefined") => {
            let pred = parse_predefined_action(v)?;
            (
                DnsRuleAction::Predefined(pred),
                &["action", "rcode", "answer", "ns", "extra"],
            )
        }
        Some(act @ ("evaluate" | "respond" | "route-options")) => {
            return Err(anyhow!("dns rule action '{act}' is not implemented"));
        }
        Some(other) => {
            return Err(anyhow!("unsupported dns rule action '{other}'"));
        }
    };

    let matcher = parse_dns_matcher(v, obj, action_fields)?;
    if matcher.has_explicit_ip_fields() && !matches!(action, DnsRuleAction::Route { .. }) {
        return Err(anyhow!(
            "dns rule: address filter fields (ip_cidr/ip_is_private/ip_accept_any/rule_set_ip_cidr_accept_empty) are only valid on route rules"
        ));
    }
    Ok(DnsRule { matcher, action })
}

fn parse_dns_matcher(
    v: &Value,
    obj: &serde_json::Map<String, Value>,
    extra_allowed: &[&str],
) -> Result<DnsRuleMatcher> {
    let rule_type = parse_opt_str(v, "type", "dns rule")?;
    let is_logical = match rule_type {
        Some("logical") => true,
        None | Some("") | Some("default") => false,
        Some(other) => return Err(anyhow!("unsupported dns rule type '{other}'")),
    };

    let matcher_fields = if is_logical {
        LOGICAL_MATCHER_FIELDS
    } else {
        DEFAULT_MATCHER_FIELDS
    };

    for k in obj.keys() {
        let ks = k.as_str();
        if matcher_fields.contains(&ks) || extra_allowed.contains(&ks) {
            continue;
        }
        if UNSUPPORTED_RULE_MATCHERS.contains(&ks) {
            return Err(anyhow!("dns rule matcher '{k}' is not implemented"));
        }
        return Err(anyhow!("dns rule: unknown field '{k}'"));
    }

    let invert = parse_opt_bool(v, "invert", "dns rule")?.unwrap_or(false);

    if is_logical {
        let mode = match parse_opt_str(v, "mode", "dns logical rule")? {
            Some("and") => LogicalMode::And,
            Some("or") => LogicalMode::Or,
            Some(other) => return Err(anyhow!("invalid dns logical rule mode '{other}'")),
            None => return Err(anyhow!("dns logical rule missing 'mode'")),
        };
        let sub_arr = v
            .get("rules")
            .and_then(|x| x.as_array())
            .ok_or_else(|| anyhow!("dns logical rule missing 'rules' array"))?;
        let mut rules = Vec::with_capacity(sub_arr.len());
        for sub in sub_arr {
            let sub_obj = sub
                .as_object()
                .ok_or_else(|| anyhow!("dns logical sub-rule must be an object"))?;
            rules.push(parse_dns_matcher(sub, sub_obj, &[])?);
        }
        return Ok(DnsRuleMatcher::Logical {
            mode,
            rules,
            invert,
        });
    }

    let domain: Vec<String> = parse_str_list_strict(v, "domain", "dns rule")?
        .into_iter()
        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let domain_suffix: Vec<String> = parse_str_list_strict(v, "domain_suffix", "dns rule")?
        .into_iter()
        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty() && d != ".")
        .collect();
    let domain_keyword: Vec<String> = parse_str_list_strict(v, "domain_keyword", "dns rule")?
        .into_iter()
        .map(|k| k.to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    let mut domain_regex = Vec::new();
    for pat in parse_str_list_strict(v, "domain_regex", "dns rule")? {
        let re =
            Regex::new(&pat).map_err(|e| anyhow!("invalid dns rule domain_regex '{pat}': {e}"))?;
        domain_regex.push(re);
    }
    let query_type = parse_query_type_list(v, "query_type")?;
    let inbound = parse_str_list_strict(v, "inbound", "dns rule")?;
    let rule_set = parse_str_list_strict(v, "rule_set", "dns rule")?;
    let rule_set_ip_cidr_accept_empty =
        parse_opt_bool(v, "rule_set_ip_cidr_accept_empty", "dns rule")?.unwrap_or(false);
    let mut ip_cidr = crate::route::IpRangeList::default();
    for cidr in parse_str_list_strict(v, "ip_cidr", "dns rule")? {
        ip_cidr
            .push_cidr(&cidr)
            .map_err(|e| anyhow!("invalid dns rule ip_cidr '{cidr}': {e}"))?;
    }
    let ip_is_private = parse_opt_bool(v, "ip_is_private", "dns rule")?.unwrap_or(false);
    let ip_accept_any = parse_opt_bool(v, "ip_accept_any", "dns rule")?.unwrap_or(false);

    // Upstream sing-box 1.14.11 rejects combining query_type with response match
    // fields (ip_cidr / ip_is_private / ip_accept_any) when match_response is absent.
    if !query_type.is_empty() && (!ip_cidr.is_empty() || ip_is_private || ip_accept_any) {
        return Err(anyhow!(
            "dns rule: Response Match Fields (ip_cidr, ip_is_private, ip_accept_any) require match_response to be enabled when combined with query_type"
        ));
    }

    Ok(DnsRuleMatcher::Default(DnsDefaultMatcher {
        domain,
        domain_suffix,
        domain_keyword,
        domain_regex,
        query_type,
        inbound,
        rule_set,
        rule_set_ip_cidr_accept_empty,
        ip_cidr,
        ip_is_private,
        ip_accept_any,
        invert,
    }))
}

fn parse_query_type_one(v: &Value) -> Result<u16> {
    match v {
        Value::Number(n) => {
            let x = n
                .as_u64()
                .ok_or_else(|| anyhow!("invalid dns query_type number: {n}"))?;
            Ok(u16::try_from(x)?)
        }
        Value::String(s) => parse_qtype_name(s),
        other => Err(anyhow!("invalid dns query_type value: {other}")),
    }
}

fn parse_qtype_name(s: &str) -> Result<u16> {
    let up = s.trim().to_ascii_uppercase();
    if let Ok(num) = up.parse::<u16>() {
        return Ok(num);
    }
    match up.as_str() {
        "A" => Ok(QTYPE_A),
        "NS" => Ok(QTYPE_NS),
        "CNAME" => Ok(QTYPE_CNAME),
        "SOA" => Ok(QTYPE_SOA),
        "PTR" => Ok(QTYPE_PTR),
        "MX" => Ok(QTYPE_MX),
        "TXT" => Ok(QTYPE_TXT),
        "AAAA" => Ok(QTYPE_AAAA),
        "SRV" => Ok(QTYPE_SRV),
        "NAPTR" => Ok(35),
        "OPT" => Ok(QTYPE_OPT),
        "DS" => Ok(43),
        "RRSIG" => Ok(46),
        "NSEC" => Ok(47),
        "DNSKEY" => Ok(48),
        "SVCB" => Ok(64),
        "HTTPS" => Ok(65),
        "SPF" => Ok(99),
        "AXFR" => Ok(252),
        "ANY" | "*" => Ok(255),
        "CAA" => Ok(257),
        _ => Err(anyhow!("unknown DNS query_type '{s}'")),
    }
}

fn parse_query_type_list(v: &Value, k: &str) -> Result<Vec<u16>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                out.push(parse_query_type_one(item)?);
            }
            Ok(out)
        }
        Some(single) => Ok(vec![parse_query_type_one(single)?]),
    }
}

fn parse_predefined_action(v: &Value) -> Result<PredefinedResponse> {
    let rcode = match v.get("rcode") {
        None | Some(Value::Null) => RCODE_NOERROR,
        Some(Value::Number(n)) => {
            let x = n
                .as_u64()
                .ok_or_else(|| anyhow!("invalid predefined rcode: {n}"))?;
            if x > 15 {
                return Err(anyhow!("predefined rcode out of range (0..15): {x}"));
            }
            x as u8
        }
        Some(Value::String(s)) => parse_rcode_str(s)?,
        Some(other) => return Err(anyhow!("invalid predefined rcode value: {other}")),
    };

    let answer = parse_predefined_rr_list(v, "answer")?;
    let ns = parse_predefined_rr_list(v, "ns")?;
    let extra = parse_predefined_rr_list(v, "extra")?;

    Ok(PredefinedResponse {
        rcode,
        answer,
        ns,
        extra,
    })
}

fn parse_rcode_str(s: &str) -> Result<u8> {
    let up = s.trim().to_ascii_uppercase();
    if up.is_empty() {
        return Ok(RCODE_NOERROR);
    }
    if let Ok(num) = up.parse::<u8>() {
        if num <= 15 {
            return Ok(num);
        }
    }
    match up.as_str() {
        "NOERROR" => Ok(0),
        "FORMERR" => Ok(1),
        "SERVFAIL" => Ok(2),
        "NXDOMAIN" => Ok(3),
        "NOTIMP" => Ok(4),
        "REFUSED" => Ok(5),
        "YXDOMAIN" => Ok(6),
        "YXRRSET" => Ok(7),
        "NXRRSET" => Ok(8),
        "NOTAUTH" => Ok(9),
        "NOTZONE" => Ok(10),
        _ => Err(anyhow!("unknown DNS rcode '{s}'")),
    }
}

fn parse_predefined_rr_list(v: &Value, k: &str) -> Result<Vec<PredefinedRecord>> {
    let raw_list = parse_str_list_strict(v, k, "dns predefined rule")?;
    let mut out = Vec::with_capacity(raw_list.len());
    for line in raw_list {
        out.push(parse_predefined_record(&line)?);
    }
    Ok(out)
}

fn tokenize_rr(line: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut s = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        s.push(esc);
                    }
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    s.push(c);
                }
            }
            if !closed {
                return Err(anyhow!("unterminated quoted string in DNS record '{line}'"));
            }
            tokens.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                s.push(c);
                chars.next();
            }
            tokens.push(s);
        }
    }
    Ok(tokens)
}

fn encode_dns_name(name: &str) -> Result<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("invalid DNS name label '{label}' in '{name}'"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        return Err(anyhow!("DNS name exceeds 255 bytes: '{name}'"));
    }
    Ok(out)
}

/// Parse an RFC 1035 zone-file resource record string:
/// `<name> [ttl] [IN] <TYPE> <rdata...>`
fn parse_predefined_record(line: &str) -> Result<PredefinedRecord> {
    let tokens = tokenize_rr(line)?;
    if tokens.len() < 3 {
        return Err(anyhow!("invalid predefined DNS record '{line}'"));
    }
    let name = tokens[0].clone();
    // Validate owner name encoding early.
    let _ = encode_dns_name(&name)?;

    let mut idx = 1usize;
    let mut ttl: u32 = DEFAULT_CACHE_TTL_SECS;
    if idx < tokens.len() {
        if let Ok(parsed_ttl) = tokens[idx].parse::<u32>() {
            ttl = parsed_ttl;
            idx += 1;
        }
    }
    let rclass: u16 = 1; // IN
    if idx < tokens.len() && tokens[idx].eq_ignore_ascii_case("IN") {
        idx += 1;
    }
    if idx >= tokens.len() {
        return Err(anyhow!("predefined DNS record missing type: '{line}'"));
    }
    let rtype_str = tokens[idx].to_ascii_uppercase();
    idx += 1;
    let rdata_tokens = &tokens[idx..];
    if rdata_tokens.is_empty() {
        return Err(anyhow!("predefined DNS record missing rdata: '{line}'"));
    }

    let (rtype, rdata, ip) = match rtype_str.as_str() {
        "A" => {
            if rdata_tokens.len() != 1 {
                return Err(anyhow!("invalid A record rdata in '{line}'"));
            }
            let v4: Ipv4Addr = rdata_tokens[0]
                .parse()
                .map_err(|e| anyhow!("invalid IPv4 in predefined A record '{line}': {e}"))?;
            (QTYPE_A, v4.octets().to_vec(), Some(IpAddr::V4(v4)))
        }
        "AAAA" => {
            if rdata_tokens.len() != 1 {
                return Err(anyhow!("invalid AAAA record rdata in '{line}'"));
            }
            let v6: Ipv6Addr = rdata_tokens[0]
                .parse()
                .map_err(|e| anyhow!("invalid IPv6 in predefined AAAA record '{line}': {e}"))?;
            (QTYPE_AAAA, v6.octets().to_vec(), Some(IpAddr::V6(v6)))
        }
        "CNAME" => {
            if rdata_tokens.len() != 1 {
                return Err(anyhow!("invalid CNAME record rdata in '{line}'"));
            }
            (QTYPE_CNAME, encode_dns_name(&rdata_tokens[0])?, None)
        }
        "NS" => {
            if rdata_tokens.len() != 1 {
                return Err(anyhow!("invalid NS record rdata in '{line}'"));
            }
            (QTYPE_NS, encode_dns_name(&rdata_tokens[0])?, None)
        }
        "PTR" => {
            if rdata_tokens.len() != 1 {
                return Err(anyhow!("invalid PTR record rdata in '{line}'"));
            }
            (QTYPE_PTR, encode_dns_name(&rdata_tokens[0])?, None)
        }
        "TXT" => {
            let mut rdata = Vec::new();
            for chunk_str in rdata_tokens {
                let bytes = chunk_str.as_bytes();
                if bytes.is_empty() {
                    rdata.push(0);
                } else {
                    for part in bytes.chunks(255) {
                        rdata.push(part.len() as u8);
                        rdata.extend_from_slice(part);
                    }
                }
            }
            (QTYPE_TXT, rdata, None)
        }
        "MX" => {
            if rdata_tokens.len() != 2 {
                return Err(anyhow!("invalid MX record rdata in '{line}'"));
            }
            let pref: u16 = rdata_tokens[0]
                .parse()
                .map_err(|e| anyhow!("invalid MX preference in '{line}': {e}"))?;
            let mut rdata = pref.to_be_bytes().to_vec();
            rdata.extend_from_slice(&encode_dns_name(&rdata_tokens[1])?);
            (QTYPE_MX, rdata, None)
        }
        "SRV" => {
            if rdata_tokens.len() != 4 {
                return Err(anyhow!("invalid SRV record rdata in '{line}'"));
            }
            let prio: u16 = rdata_tokens[0].parse()?;
            let weight: u16 = rdata_tokens[1].parse()?;
            let port: u16 = rdata_tokens[2].parse()?;
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&prio.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            rdata.extend_from_slice(&encode_dns_name(&rdata_tokens[3])?);
            (QTYPE_SRV, rdata, None)
        }
        "SOA" => {
            if rdata_tokens.len() != 7 {
                return Err(anyhow!("invalid SOA record rdata in '{line}'"));
            }
            let mut rdata = encode_dns_name(&rdata_tokens[0])?;
            rdata.extend_from_slice(&encode_dns_name(&rdata_tokens[1])?);
            for tok in &rdata_tokens[2..7] {
                let num: u32 = tok
                    .parse()
                    .map_err(|e| anyhow!("invalid SOA field '{tok}' in '{line}': {e}"))?;
                rdata.extend_from_slice(&num.to_be_bytes());
            }
            (QTYPE_SOA, rdata, None)
        }
        other => {
            return Err(anyhow!(
                "unsupported predefined DNS record type '{other}' in '{line}'"
            ));
        }
    };

    Ok(PredefinedRecord {
        name,
        ttl,
        rclass,
        rtype,
        rdata,
        ip,
    })
}

/// TLS options for DoQ/DoH3 servers. `enabled`, `server_name`, `insecure`,
/// `certificate`, and `certificate_path` are wired; anything else is an
/// explicit error, not a swallow.
fn parse_dns_tls(v: &Value, tag: &str) -> Result<crate::dns_quic::DnsTlsOpts> {
    let mut opts = crate::dns_quic::DnsTlsOpts::default();
    let Some(tls) = v.get("tls").filter(|t| !t.is_null()) else {
        return Ok(opts);
    };
    let Some(map) = tls.as_object() else {
        return Err(anyhow!("dns server '{tag}': tls must be an object"));
    };
    for k in map.keys() {
        match k.as_str() {
            "enabled" | "server_name" | "insecure" | "certificate" | "certificate_path" => {}
            other => {
                return Err(anyhow!(
                    "dns server '{tag}': tls.{other} unsupported for quic/h3 dns in this kernel (only server_name/insecure/certificate/certificate_path wired)"
                ))
            }
        }
    }
    let tls_ctx = format!("dns server '{tag}' tls");
    if !crate::core::b_strict(tls, "enabled", &tls_ctx)?
        && tls.get("enabled").is_some_and(|x| !x.is_null())
    {
        return Err(anyhow!(
            "dns server '{tag}': tls.enabled=false invalid for quic/h3 dns (TLS is mandatory)"
        ));
    }
    opts.server_name = crate::core::s_strict(tls, "server_name", &tls_ctx)?
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string());
    if let Some(name) = &opts.server_name {
        crate::core::check_server_name(name, &format!("{tls_ctx}.server_name"))?;
    }
    opts.insecure = crate::core::b_strict(tls, "insecure", &tls_ctx)?;
    opts.ca_pem = crate::tls_util::pem_from_cfg(tls, "certificate", "certificate_path")
        .map_err(|e| anyhow!("dns server '{tag}': {e}"))?;
    if let Some(pem) = opts.ca_pem.as_deref() {
        crate::tls_util::root_cert_store_with_pem(Some(pem))
            .map_err(|e| anyhow!("dns server '{tag}': {e}"))?;
    }
    Ok(opts)
}

pub fn build_query_pub(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    build_query(id, host, qtype)
}

/// Answers as Clash/mihomo `/dns/query` JSON entries.
pub fn parse_answers_pub(buf: &[u8]) -> Vec<Value> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    let mut qname = String::new();
    for i in 0..qd {
        match read_dns_name_full(buf, pos) {
            Ok((name, next)) => {
                if i == 0 {
                    qname = name;
                }
                pos = next + 4;
            }
            Err(_) => return out,
        }
    }
    for _ in 0..an {
        let Ok((name, next)) = read_dns_name_full(buf, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        let rdata = &buf[pos..pos + rdlen];
        let data = match (rtype, rdlen) {
            (1, 4) => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            (28, 16) => {
                let octets: [u8; 16] = rdata.try_into().unwrap();
                Ipv6Addr::from(octets).to_string()
            }
            (5, _) | (2, _) | (12, _) => read_dns_name_full(buf, pos)
                .map(|(n, _)| n)
                .unwrap_or_default(),
            (16, _) if rdlen > 1 => String::from_utf8_lossy(&rdata[1..]).to_string(),
            _ => hex::encode(rdata),
        };
        out.push(serde_json::json!({
            "name": if name.is_empty() { qname.clone() } else { name },
            "type": rtype,
            "TTL": ttl,
            "data": data,
        }));
        pos += rdlen;
    }
    out
}

fn read_dns_name_full(buf: &[u8], mut pos: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = 0usize;
    for _ in 0..128 {
        if pos >= buf.len() {
            return Err(anyhow!("dns name out of bounds"));
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            return Ok((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(anyhow!("dns compression pointer truncated"));
            }
            if !jumped {
                end = pos + 2;
                jumped = true;
            }
            pos = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
            continue;
        }
        let start = pos + 1;
        let stop = start + len as usize;
        if stop > buf.len() {
            return Err(anyhow!("dns label out of bounds"));
        }
        labels.push(String::from_utf8_lossy(&buf[start..stop]).to_string());
        pos = stop;
    }
    Err(anyhow!("dns name too many labels"))
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let s = input.trim();
    if let Some(after_open) = s.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 address: {input}"))?;
        let host = after_open[..close].to_string();
        // Bracketed form must hold a valid IPv6 address
        // (`[not-v6]:53`, `[127.0.0.1]:53` are not endpoints)
        // and carry no tail other than `:port`.
        host.parse::<Ipv6Addr>()
            .map_err(|_| anyhow!("invalid ipv6 address: {input}"))?;
        let tail = &after_open[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            match p.parse::<u16>()? {
                0 => default_port,
                p => p,
            }
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(anyhow!("invalid ipv6 address: {input}"));
        };
        return Ok((host, port));
    }
    // Bare IPv6 address without brackets
    if s.parse::<Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        let port = match p.parse::<u16>()? {
            // Explicit :0 is the upstream zero value: default.
            0 => default_port,
            p => p,
        };
        return Ok((h.to_string(), port));
    }
    Ok((s.to_string(), default_port))
}

// ============================================================================
// Transports: Local / UDP / TCP / DoT / DoH
// ============================================================================

/// Direct UDP DNS lookup over an explicit constrained outbound (used by `warp-dual`
/// built-in tunnel DNS to query IP-literal DNS servers like `1.1.1.1:53` through the
/// WG tunnel without ever touching the physical NIC).
pub(crate) async fn query_udp_via_outbound(
    ob: &crate::core::OutboundRef,
    detour_tag: &str,
    server: SocketAddr,
    host: &str,
    strategy: &str,
) -> Result<Vec<IpAddr>> {
    let eff_strat = if strategy.is_empty() {
        "prefer_ipv4"
    } else {
        strategy
    };
    let s_ip = server.ip().to_string();
    let s_port = server.port();
    let run_q = |qtype: u16| {
        let s_ip = s_ip.clone();
        async move {
            let id: u16 = rand::thread_rng().gen();
            let req = build_query(id, host, qtype)?;
            let resp = query_udp(&s_ip, s_port, &req, Some((detour_tag, ob, true))).await?;
            parse_response_with_ttl(&resp).map(|(ips, _)| ips)
        }
    };
    match eff_strat {
        "ipv4_only" => apply_strategy(run_q(QTYPE_A).await?, eff_strat, host),
        "ipv6_only" => apply_strategy(run_q(QTYPE_AAAA).await?, eff_strat, host),
        _ => {
            let (a_res, aaaa_res) = tokio::join!(run_q(QTYPE_A), run_q(QTYPE_AAAA));
            let mut ips = Vec::new();
            let mut first_err = None;
            match a_res {
                Ok(v4s) => {
                    for ip in v4s {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(e) => first_err = Some(e),
            }
            match aaaa_res {
                Ok(v6s) => {
                    for ip in v6s {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            if ips.is_empty() {
                Err(first_err.unwrap_or_else(|| anyhow!("tunnel dns returned no records for {host}")))
            } else {
                apply_strategy(ips, eff_strat, host)
            }
        }
    }
}

/// Isolated Bootstrap DNS resolver for tunnel endpoints (Leak Surface 5).
/// - Strict host whitelist: refuses any non-endpoint host.
/// - Isolated cache: completely separate from `DnsClient.cache`.
/// - Dedicated direct channel (IP-literal UDP/53, configured `bootstrap_dns` server tag with
///   `is_bootstrap: true` cache-bypass, or OS bootstrap lookup).
/// - Structured audit log on `target: "dns.bootstrap"`.
pub struct BootstrapResolver {
    outbound_tag: String,
    allowed_hosts: std::collections::HashSet<String>,
    bootstrap_server: Option<SocketAddr>,
    bootstrap_dns_tag: Option<String>,
    dns_client: Mutex<Option<Arc<DnsClient>>>,
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl BootstrapResolver {
    pub fn new(
        outbound_tag: impl Into<String>,
        allowed_hosts: impl IntoIterator<Item = String>,
        bootstrap_server: Option<SocketAddr>,
    ) -> Self {
        Self::with_dns_tag(outbound_tag, allowed_hosts, bootstrap_server, None)
    }

    pub fn with_dns_tag(
        outbound_tag: impl Into<String>,
        allowed_hosts: impl IntoIterator<Item = String>,
        bootstrap_server: Option<SocketAddr>,
        bootstrap_dns_tag: Option<String>,
    ) -> Self {
        let allowed_hosts = allowed_hosts
            .into_iter()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        Self {
            outbound_tag: outbound_tag.into(),
            allowed_hosts,
            bootstrap_server,
            bootstrap_dns_tag: bootstrap_dns_tag.filter(|s| !s.is_empty()),
            dns_client: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn attach_dns(&self, dns: Arc<DnsClient>) {
        *self.dns_client.lock().unwrap() = Some(dns);
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let norm = host.trim_end_matches('.').to_ascii_lowercase();
        if !self.allowed_hosts.contains(&norm) {
            return Err(anyhow!(
                "bootstrap dns refused non-endpoint host '{host}' for outbound '{}'",
                self.outbound_tag
            ));
        }

        // Check isolated bootstrap cache (60s TTL).
        {
            let guard = self.cache.lock().unwrap();
            if let Some((ips, exp)) = guard.get(&norm) {
                if Instant::now() < *exp && !ips.is_empty() {
                    return Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
                }
            }
        }

        // Explicit DirectOnly + is_bootstrap context marker for audit & cache-isolation boundary.
        let bootstrap_ctx = crate::core::DialContext {
            constraint: crate::core::EgressConstraint::DirectOnly {
                tag: "bootstrap".into(),
            },
            inbound_tag: None,
            original_domain: Some(host.to_string()),
            is_bootstrap: true,
        };

        let ips: Vec<IpAddr> = if let Some(srv) = self.bootstrap_server {
            let s_ip = srv.ip().to_string();
            let s_port = srv.port();
            let id_a: u16 = rand::thread_rng().gen();
            let id_aaaa: u16 = rand::thread_rng().gen();
            let req_a = build_query(id_a, host, QTYPE_A)?;
            let req_aaaa = build_query(id_aaaa, host, QTYPE_AAAA)?;
            let (ra, raaaa) = tokio::join!(
                query_udp(&s_ip, s_port, &req_a, None),
                query_udp(&s_ip, s_port, &req_aaaa, None),
            );
            let mut out = Vec::new();
            if let Ok(resp) = ra {
                if let Ok((v4s, _)) = parse_response_with_ttl(&resp) {
                    for ip in v4s {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
            if let Ok(resp) = raaaa {
                if let Ok((v6s, _)) = parse_response_with_ttl(&resp) {
                    for ip in v6s {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
            if out.is_empty() {
                return Err(anyhow!(
                    "bootstrap dns server {srv} returned no addresses for endpoint '{host}'"
                ));
            }
            out
        } else if let Some(ref dns_tag) = self.bootstrap_dns_tag {
            let dns = self.dns_client.lock().unwrap().clone().ok_or_else(|| {
                anyhow!(
                    "bootstrap_dns tag '{dns_tag}' for outbound '{}' requires attached DnsClient (fail-closed)",
                    self.outbound_tag
                )
            })?;
            let out = dns
                .lookup_with_constraint_opts(host, Some(dns_tag.as_str()), "", &bootstrap_ctx, true)
                .await
                .map_err(|e| {
                    anyhow!(
                        "bootstrap_dns tag '{dns_tag}' failed to resolve endpoint '{host}' for outbound '{}': {e}",
                        self.outbound_tag
                    )
                })?;
            if out.is_empty() {
                return Err(anyhow!(
                    "bootstrap_dns tag '{dns_tag}' returned no addresses for endpoint '{host}'"
                ));
            }
            out
        } else {
            let addrs =
                tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
                    .await
                    .map_err(|_| anyhow!("bootstrap dns timeout for '{host}'"))??;
            let mut out = Vec::new();
            for sa in addrs {
                let ip = sa.ip();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            if out.is_empty() {
                return Err(anyhow!(
                    "bootstrap dns returned no addresses for endpoint '{host}'"
                ));
            }
            out
        };

        tracing::info!(
            target: "dns.bootstrap",
            outbound = %self.outbound_tag,
            host = %host,
            resolved = ?ips,
            "bootstrap dns resolved tunnel endpoint"
        );

        {
            let mut guard = self.cache.lock().unwrap();
            guard.insert(norm, (ips.clone(), Instant::now() + Duration::from_secs(60)));
        }

        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
    }
}

async fn query_local(host: &str) -> Result<Vec<IpAddr>> {
    let addrs = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, 0))).await??;
    let mut out = Vec::new();
    for sa in addrs {
        let ip = sa.ip();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("local dns lookup returned no addresses for {host}"));
    }
    Ok(out)
}

async fn resolve_server(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await??
        .next()
        .ok_or_else(|| anyhow!("failed to resolve dns server {host}:{port}"))
}

fn detour_dial_ctx(
    det_tag: &str,
    ob: &crate::core::OutboundRef,
    forbid_direct: bool,
) -> crate::core::DialContext {
    let constraint = match ob.kind() {
        "direct" => {
            if forbid_direct {
                crate::core::EgressConstraint::TunnelOnly {
                    tag: det_tag.to_string(),
                }
            } else {
                crate::core::EgressConstraint::DirectOnly {
                    tag: det_tag.to_string(),
                }
            }
        }
        "warp" | "wireguard" | "openvpn" | "psiphon" | "tor" => {
            crate::core::EgressConstraint::TunnelOnly {
                tag: det_tag.to_string(),
            }
        }
        "selector" | "urltest" => {
            if forbid_direct {
                // Under TunnelOnly (e.g. warp-dual), enforce group-level TunnelOnly so
                // Selector/UrlTest delegate_group_ctx rejects any direct member fail-closed.
                crate::core::EgressConstraint::TunnelOnly {
                    tag: det_tag.to_string(),
                }
            } else {
                // Under non-tunnel DNS queries, let Selector/UrlTest derive member-appropriate
                // DirectOnly / TunnelOnly constraint from the currently selected member.
                crate::core::EgressConstraint::Unconstrained
            }
        }
        _ => crate::core::EgressConstraint::Unconstrained,
    };
    crate::core::DialContext {
        constraint,
        inbound_tag: None,
        original_domain: None,
        is_bootstrap: false,
    }
}

fn server_to_addr(server: &str, port: u16) -> crate::core::Addr {
    if let Ok(ip) = server.parse::<IpAddr>() {
        crate::core::Addr::Socket(SocketAddr::new(ip, port))
    } else {
        crate::core::Addr::Domain(server.to_string(), port)
    }
}

async fn query_udp(
    server: &str,
    port: u16,
    req: &[u8],
    detour: Option<(&str, &crate::core::OutboundRef, bool)>,
) -> Result<Vec<u8>> {
    let mut buf = if let Some((det_tag, ob, forbid_direct)) = detour {
        let target = server_to_addr(server, port);
        let dctx = detour_dial_ctx(det_tag, ob, forbid_direct);
        let sess = tokio::time::timeout(DNS_TIMEOUT, ob.dial_udp_ctx(&target, &dctx)).await??;
        tokio::time::timeout(DNS_TIMEOUT, sess.send(&target, req)).await??;
        let (_src, resp) = tokio::time::timeout(DNS_TIMEOUT, sess.recv()).await??;
        resp
    } else {
        let target = resolve_server(server, port).await?;
        let bind_addr = match target {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(target).await?;
        sock.send(req).await?;

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(DNS_TIMEOUT, sock.recv(&mut buf)).await??;
        buf.truncate(n);
        buf
    };

    // Check TC (truncated) bit in header flags byte 2 (0x02).
    // Leak surface 6: TC fallback to TCP MUST preserve the exact same detour.
    if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
        return query_tcp(server, port, req, detour).await;
    }
    if buf.len() < 12 {
        return Err(anyhow!("dns udp reply too short ({} bytes)", buf.len()));
    }
    let _ = &mut buf;
    Ok(buf)
}

async fn query_tcp(
    server: &str,
    port: u16,
    req: &[u8],
    detour: Option<(&str, &crate::core::OutboundRef, bool)>,
) -> Result<Vec<u8>> {
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;
    let mut stream: crate::core::BoxStream = if let Some((det_tag, ob, forbid_direct)) = detour {
        let target = server_to_addr(server, port);
        let dctx = detour_dial_ctx(det_tag, ob, forbid_direct);
        tokio::time::timeout(DNS_TIMEOUT, ob.dial_tcp_ctx(&target, &dctx)).await??
    } else {
        let target = resolve_server(server, port).await?;
        Box::pin(tokio::time::timeout(DNS_TIMEOUT, TcpStream::connect(target)).await??)
    };
    tokio::time::timeout(DNS_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(req).await?;
        stream.flush().await?;
        let resp_len = stream.read_u16().await? as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<_, anyhow::Error>(resp)
    })
    .await?
}

async fn query_tls(
    server: &str,
    port: u16,
    req: &[u8],
    detour: Option<(&str, &crate::core::OutboundRef, bool)>,
) -> Result<Vec<u8>> {
    let sni = ServerName::try_from(server.to_string())
        .map_err(|_| anyhow!("dns tls: invalid server name '{server}'"))?;
    let connector = TlsConnector::from(tls_client_config());
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;

    tokio::time::timeout(DNS_TIMEOUT, async {
        let raw: crate::core::BoxStream = if let Some((det_tag, ob, forbid_direct)) = detour {
            let target = server_to_addr(server, port);
            let dctx = detour_dial_ctx(det_tag, ob, forbid_direct);
            ob.dial_tcp_ctx(&target, &dctx).await?
        } else {
            let target = resolve_server(server, port).await?;
            Box::pin(TcpStream::connect(target).await?)
        };
        let mut tls = connector.connect(sni, raw).await?;
        tls.write_all(&len.to_be_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;
        let resp_len = tls.read_u16().await? as usize;
        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok::<_, anyhow::Error>(resp)
    })
    .await?
}

async fn query_https(
    server: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    req: &[u8],
    detour: Option<(&str, &crate::core::OutboundRef, bool)>,
) -> Result<Vec<u8>> {
    let sni = ServerName::try_from(server.to_string())
        .map_err(|_| anyhow!("dns https: invalid server name '{server}'"))?;
    let connector = TlsConnector::from(tls_client_config());

    let host_hdr = if port == 443 {
        if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]")
        } else {
            server.to_string()
        }
    } else if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };

    let has_custom_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let has_custom_ct = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let has_custom_accept = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept"));

    let mut http_hdr = format!("POST {path} HTTP/1.1\r\n");
    if !has_custom_host {
        http_hdr.push_str(&format!("Host: {host_hdr}\r\n"));
    }
    if !has_custom_ct {
        http_hdr.push_str("Content-Type: application/dns-message\r\n");
    }
    if !has_custom_accept {
        http_hdr.push_str("Accept: application/dns-message\r\n");
    }
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        http_hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    http_hdr.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        req.len()
    ));

    tokio::time::timeout(DNS_TIMEOUT, async {
        let raw_stream: crate::core::BoxStream = if let Some((det_tag, ob, forbid_direct)) = detour {
            let target = server_to_addr(server, port);
            let dctx = detour_dial_ctx(det_tag, ob, forbid_direct);
            ob.dial_tcp_ctx(&target, &dctx).await?
        } else {
            let target = resolve_server(server, port).await?;
            Box::pin(TcpStream::connect(target).await?)
        };
        let mut tls = connector.connect(sni, raw_stream).await?;
        tls.write_all(http_hdr.as_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("doh: unexpected EOF reading HTTP response header"));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let hdr_str = std::str::from_utf8(&raw[..hdr_end])?;
        let status_line = hdr_str.split("\r\n").next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).unwrap_or("");
        if code != "200" {
            return Err(anyhow!("doh HTTP error: {status_line}"));
        }

        // DOH3-01 analogue: a DoH response without
        // `Content-Type: application/dns-message` is not a DNS message
        // (captive portals / error pages must not be parsed as DNS).
        validate_doh_content_type(hdr_str)?;

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in hdr_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.parse::<usize>().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        let mut body = raw[hdr_end + 4..].to_vec();
        if let Some(cl) = content_length {
            while body.len() < cl {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(cl);
            Ok(body)
        } else {
            // Read until EOF (Connection: close), then decode chunked if needed.
            loop {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            if is_chunked {
                decode_chunked(&body)
            } else {
                Ok(body)
            }
        }
    })
    .await?
}

/// Require `Content-Type: application/dns-message` (parameters allowed)
/// in an HTTP response header block. Missing or different type is an error.
fn validate_doh_content_type(hdr_block: &str) -> Result<()> {
    let mut seen: Option<String> = None;
    for line in hdr_block.split("\r\n").skip(1) {
        // obs-fold / leading whitespace before a field name is invalid
        // (RFC 9112) and must not be able to forge a Content-Type.
        if line.starts_with([' ', '\t']) {
            return Err(anyhow!("doh: malformed response header line"));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k != k.trim() || k.is_empty() {
                return Err(anyhow!("doh: malformed response header name"));
            }
            if k.eq_ignore_ascii_case("content-type") {
                if seen.is_some() {
                    return Err(anyhow!("doh: duplicate Content-Type header"));
                }
                let v = v.trim();
                if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(anyhow!("doh: malformed Content-Type value"));
                }
                let mut parts = v.split(';');
                let media = parts.next().unwrap_or("").trim();
                // Parameters, when present, must be token=token pairs.
                for param in parts {
                    let param = param.trim();
                    let valid = param.split_once('=').is_some_and(|(pk, pv)| {
                        !pk.trim().is_empty()
                            && !pv.trim().is_empty()
                            && pk
                                .trim()
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-!#$&^_.+".contains(&b))
                    });
                    if !valid {
                        return Err(anyhow!("doh: malformed Content-Type parameter"));
                    }
                }
                seen = Some(media.to_string());
            }
        }
    }
    match seen {
        Some(media) if media.eq_ignore_ascii_case("application/dns-message") => Ok(()),
        Some(media) => Err(anyhow!(
            "doh: unexpected Content-Type '{media}' (expected application/dns-message)"
        )),
        None => Err(anyhow!(
            "doh: missing Content-Type header (expected application/dns-message)"
        )),
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(anyhow!("doh: truncated chunked body"));
        };
        let size_str = std::str::from_utf8(&data[..pos])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(anyhow!("doh: truncated chunk payload"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn validate_strategy(strategy: &str) -> Result<()> {
    match strategy {
        "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => Ok(()),
        other => Err(anyhow!("unsupported dns strategy '{other}'")),
    }
}

fn apply_strategy(ips: Vec<IpAddr>, strategy: &str, host: &str) -> Result<Vec<IpAddr>> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V4(_) => {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
            IpAddr::V6(_) => {
                if !v6.contains(&ip) {
                    v6.push(ip);
                }
            }
        }
    }
    let out = match strategy {
        "ipv4_only" => v4,
        "ipv6_only" => v6,
        "prefer_ipv6" => {
            v6.extend(v4);
            v6
        }
        _ => {
            v4.extend(v6);
            v4
        }
    };
    if out.is_empty() {
        Err(anyhow!(
            "no addresses matching strategy '{strategy}' for {host}"
        ))
    } else {
        Ok(out)
    }
}

// ============================================================================
// DNS Wire Format (RFC 1035)
// ============================================================================

/// Parse the first question `(qname, qtype)` from a raw DNS query packet.
/// Bounds-checked for arbitrary/truncated inputs (never panics).
pub fn parse_dns_query(buf: &[u8]) -> Result<(String, u16)> {
    let (qname, qtype, _qclass, _q_end) = parse_dns_query_details(buf)?;
    Ok((qname, qtype))
}

/// Internal variant returning `(qname, qtype, qclass, question_end_offset)`.
pub(crate) fn parse_dns_query_details(buf: &[u8]) -> Result<(String, u16, u16, usize)> {
    if buf.len() < 12 {
        return Err(anyhow!("dns query too short ({} bytes)", buf.len()));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) != 0 {
        return Err(anyhow!("dns packet is a response (QR=1), not a query"));
    }
    let opcode = (flags >> 11) & 0x0F;
    if opcode != 0 {
        return Err(anyhow!("dns query unsupported opcode {opcode}"));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 {
        return Err(anyhow!("dns query has QDCOUNT=0"));
    }
    let (qname, pos) = read_dns_name(buf, 12)?;
    if pos + 4 > buf.len() {
        return Err(anyhow!("dns query truncated in question tail"));
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    Ok((qname, qtype, qclass, pos + 4))
}

fn read_dns_name(buf: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut jumped = 0usize;
    let mut steps = 0usize;
    let mut total_len = 0usize;

    loop {
        if pos >= buf.len() {
            return Err(anyhow!("dns name out of bounds"));
        }
        steps += 1;
        if steps > 128 {
            return Err(anyhow!("dns name too many labels"));
        }
        let len = buf[pos];
        if len == 0 {
            let final_pos = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), final_pos));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(anyhow!("dns compression pointer truncated"));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            if ptr >= buf.len() {
                return Err(anyhow!("dns compression pointer out of bounds"));
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumped += 1;
            if jumped > 16 {
                return Err(anyhow!("dns compression pointer loop"));
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(anyhow!("dns invalid label prefix 0x{len:02x}"));
        }
        let llen = len as usize;
        let label_start = pos + 1;
        let label_end = label_start + llen;
        if label_end > buf.len() {
            return Err(anyhow!("dns label truncated"));
        }
        total_len += llen + 1;
        if total_len > 255 {
            return Err(anyhow!("dns name exceeds 255 bytes"));
        }
        let label = std::str::from_utf8(&buf[label_start..label_end])
            .map_err(|_| anyhow!("dns label is not valid utf-8"))?;
        labels.push(label.to_ascii_lowercase());
        pos = label_end;
    }
}

#[allow(dead_code)]
fn build_synthetic_response(query: &[u8], q_end: usize, ips: &[IpAddr], rtype: u16) -> Vec<u8> {
    build_synthetic_response_ttl(query, q_end, ips, rtype, DEFAULT_CACHE_TTL_SECS)
}

fn build_synthetic_response_ttl(
    query: &[u8],
    q_end: usize,
    ips: &[IpAddr],
    rtype: u16,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + ips.len() * 28);
    // Preserve query ID
    resp.push(query[0]);
    resp.push(query[1]);
    // QR=1, Opcode=0, AA=0, TC=0, preserve RD
    resp.push(0x80 | (query[2] & 0x01));
    // RA=1, Z=0, RCODE=0 (NOERROR)
    resp.push(0x80);
    // QDCOUNT=1, ANCOUNT=ips.len(), NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Copy first question verbatim
    resp.extend_from_slice(&query[12..q_end]);
    for ip in ips {
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to offset 12
        resp.extend_from_slice(&rtype.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&ttl.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                resp.extend_from_slice(&16u16.to_be_bytes());
                resp.extend_from_slice(&v6.octets());
            }
        }
    }
    resp
}

fn build_rcode_response(query: &[u8], q_end: usize, rcode: u8) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end);
    resp.push(query[0]);
    resp.push(query[1]);
    resp.push(0x80 | (query[2] & 0x01)); // QR=1, preserve RD
    resp.push(0x80 | (rcode & 0x0F)); // RA=1, RCODE
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&query[12..q_end]);
    resp
}

fn resolve_predefined_owner<'a>(rr_name: &'a str, qname: &'a str) -> &'a str {
    let trimmed = rr_name.trim_end_matches('.');
    if trimmed == "*" {
        return qname;
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        let suffix_lc = suffix.to_ascii_lowercase();
        if !suffix_lc.is_empty() && match_suffix(qname, &suffix_lc) {
            return qname;
        }
    }
    rr_name
}

fn build_predefined_response(
    query: &[u8],
    q_end: usize,
    qname: &str,
    pred: &PredefinedResponse,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + 128);
    resp.push(query[0]);
    resp.push(query[1]);
    resp.push(0x80 | (query[2] & 0x01)); // QR=1, preserve RD
    resp.push(0x80 | (pred.rcode & 0x0F)); // RA=1, RCODE
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&(pred.answer.len() as u16).to_be_bytes());
    resp.extend_from_slice(&(pred.ns.len() as u16).to_be_bytes());
    resp.extend_from_slice(&(pred.extra.len() as u16).to_be_bytes());
    resp.extend_from_slice(&query[12..q_end]);

    let append_rr = |buf: &mut Vec<u8>, rr: &PredefinedRecord| {
        let owner = resolve_predefined_owner(&rr.name, qname);
        if let Ok(name_wire) = encode_dns_name(owner) {
            buf.extend_from_slice(&name_wire);
            buf.extend_from_slice(&rr.rtype.to_be_bytes());
            buf.extend_from_slice(&rr.rclass.to_be_bytes());
            buf.extend_from_slice(&rr.ttl.to_be_bytes());
            buf.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
            buf.extend_from_slice(&rr.rdata);
        }
    };
    for rr in &pred.answer {
        append_rr(&mut resp, rr);
    }
    for rr in &pred.ns {
        append_rr(&mut resp, rr);
    }
    for rr in &pred.extra {
        append_rr(&mut resp, rr);
    }
    resp
}

/// Inject an EDNS0 Client Subnet (RFC 7871, option code 8) into a raw DNS query.
/// If the query already contains an OPT record with ECS, it is left unmodified.
fn append_ecs_to_query(query: &[u8], ecs: &ClientSubnet) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }
    let opt_payload_len = (4 + ecs.addr_bytes.len()) as u16;
    let mut ecs_opt = Vec::with_capacity(4 + opt_payload_len as usize);
    ecs_opt.extend_from_slice(&EDNS_OPTION_ECS.to_be_bytes());
    ecs_opt.extend_from_slice(&opt_payload_len.to_be_bytes());
    ecs_opt.extend_from_slice(&ecs.family.to_be_bytes());
    ecs_opt.push(ecs.source_prefix);
    ecs_opt.push(0); // scope prefix length = 0 in query
    ecs_opt.extend_from_slice(&ecs.addr_bytes);

    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    // Try to locate an existing OPT record in Additional section.
    if arcount > 0 {
        let mut pos = 12usize;
        let mut ok = true;
        for _ in 0..qdcount {
            match skip_dns_name(query, pos) {
                Ok(p) if p + 4 <= query.len() => pos = p + 4,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for _ in 0..(ancount + nscount) {
                match skip_dns_name(query, pos) {
                    Ok(p) if p + 10 <= query.len() => {
                        let rdlen = u16::from_be_bytes([query[p + 8], query[p + 9]]) as usize;
                        if p + 10 + rdlen > query.len() {
                            ok = false;
                            break;
                        }
                        pos = p + 10 + rdlen;
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok {
            for _ in 0..arcount {
                let Ok(p) = skip_dns_name(query, pos) else {
                    break;
                };
                if p + 10 > query.len() {
                    break;
                }
                let rtype = u16::from_be_bytes([query[p], query[p + 1]]);
                let rdlen = u16::from_be_bytes([query[p + 8], query[p + 9]]) as usize;
                let rdata_start = p + 10;
                let rdata_end = rdata_start + rdlen;
                if rdata_end > query.len() {
                    break;
                }
                if rtype == QTYPE_OPT {
                    // Check whether ECS option (8) is already present.
                    let mut op = rdata_start;
                    while op + 4 <= rdata_end {
                        let code = u16::from_be_bytes([query[op], query[op + 1]]);
                        let olen = u16::from_be_bytes([query[op + 2], query[op + 3]]) as usize;
                        if code == EDNS_OPTION_ECS {
                            return query.to_vec();
                        }
                        op = op.saturating_add(4 + olen);
                    }
                    // Splice ECS option into the existing OPT RR.
                    let new_rdlen = (rdlen + ecs_opt.len()) as u16;
                    let mut out = Vec::with_capacity(query.len() + ecs_opt.len());
                    out.extend_from_slice(&query[..p + 8]);
                    out.extend_from_slice(&new_rdlen.to_be_bytes());
                    out.extend_from_slice(&query[rdata_start..rdata_end]);
                    out.extend_from_slice(&ecs_opt);
                    out.extend_from_slice(&query[rdata_end..]);
                    return out;
                }
                pos = rdata_end;
            }
        }
    }

    // No OPT record present: append a new OPT pseudo-RR and increment ARCOUNT.
    let mut out = Vec::with_capacity(query.len() + 11 + ecs_opt.len());
    out.extend_from_slice(query);
    let new_arcount = (arcount as u16).saturating_add(1);
    out[10..12].copy_from_slice(&new_arcount.to_be_bytes());
    out.push(0x00); // root name
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&4096u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE + flags
    out.extend_from_slice(&(ecs_opt.len() as u16).to_be_bytes());
    out.extend_from_slice(&ecs_opt);
    out
}

/// Decide whether a wire query may use the response cache, returning the
/// EDNS key part: `Some(None)` = plain query (no OPT), `Some(Some((do,
/// udp_payload_size)))` = EDNS0 query. Outer `None` = bypass cache (read
/// and write): multiple questions, OPT/IXFR/AXFR/ANY qtypes, any client
/// EDNS option (response may depend on it and it is not in the key),
/// multiple/misplaced OPT, non-zero EDNS version or extended RCODE bits,
/// any non-OPT record in answer/authority/additional (TSIG, SIG(0), ...),
/// malformed sections, or any header bit outside RD/AD/CD (the three
/// bits carried in the cache key): QR, opcode, AA, TC, RA, Z and RCODE
/// must all be zero. Non-QUERY opcodes are already rejected earlier by
/// `parse_dns_query_details` in `exchange_ctx` (the only caller of the
/// wire cache), so they can neither read nor populate it; this check
/// is defence in depth for opcode and additionally keeps AA/TC/RA/Z/
/// RCODE-bearing queries — which `parse_dns_query_details` lets
/// through and upstreams may answer differently (e.g. FORMERR) —
/// from sharing or polluting a normal query's cache entry (DNS-02).
fn query_wire_cacheable(query: &[u8], qtype: u16) -> Option<Option<(bool, u16)>> {
    if matches!(qtype, QTYPE_OPT | 251 | 252 | 255) || query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    // Only RD (0x0100), AD (0x0020) and CD (0x0010) may be set; they
    // are part of the wire cache key. Everything else bypasses.
    if flags & !0x0130 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(query, pos).ok()?;
        if pos + 4 > query.len() {
            return None;
        }
        pos += 4;
    }
    let mut edns: Option<(bool, u16)> = None;
    for section in 0..3 {
        let count = [ancount, nscount, arcount][section];
        for _ in 0..count {
            let p = skip_dns_name(query, pos).ok()?;
            if p + 10 > query.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([query[p], query[p + 1]]);
            let rdlen = u16::from_be_bytes([query[p + 8], query[p + 9]]) as usize;
            if p + 10 + rdlen > query.len() {
                return None;
            }
            if rtype != QTYPE_OPT || section != 2 {
                // Any non-OPT record (TSIG/SIG(0)/data in a query) or an
                // OPT outside additional: answer may depend on it.
                return None;
            }
            if edns.is_some() || rdlen > 0 {
                // Multiple OPT, or EDNS options present (ECS, cookie,
                // NSID, padding, ...): answer may depend on them.
                return None;
            }
            let opt_ttl =
                u32::from_be_bytes([query[p + 4], query[p + 5], query[p + 6], query[p + 7]]);
            // Extended RCODE (bits 24-31) and EDNS version (bits 16-23)
            // must be zero; anything else gets a different (BADVERS)
            // answer and must not share a cache entry.
            if opt_ttl >> 16 != 0 {
                return None;
            }
            let udp_size = u16::from_be_bytes([query[p + 2], query[p + 3]]);
            edns = Some((opt_ttl & 0x8000 != 0, udp_size));
            pos = p + 10 + rdlen;
        }
    }
    Some(edns)
}

/// Decrement every RR TTL in answer/authority/additional by `elapsed_secs`
/// (saturating at 0) for a wire-cache hit. OPT pseudo-RRs are skipped:
/// their TTL field carries extended RCODE/flags, not a TTL. Malformed
/// input stops the walk silently; never panics.
fn decrement_response_ttls(buf: &mut [u8], elapsed_secs: u64) {
    if elapsed_secs == 0 || buf.len() < 12 {
        return;
    }
    let dec = u32::try_from(elapsed_secs).unwrap_or(u32::MAX);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let counts = [
        u16::from_be_bytes([buf[6], buf[7]]) as usize,
        u16::from_be_bytes([buf[8], buf[9]]) as usize,
        u16::from_be_bytes([buf[10], buf[11]]) as usize,
    ];
    let mut pos = 12usize;
    for _ in 0..qdcount {
        match skip_dns_name(buf, pos) {
            Ok(p) if p + 4 <= buf.len() => pos = p + 4,
            _ => return,
        }
    }
    for count in counts {
        for _ in 0..count {
            let Ok(p) = skip_dns_name(buf, pos) else {
                return;
            };
            if p + 10 > buf.len() {
                return;
            }
            let rtype = u16::from_be_bytes([buf[p], buf[p + 1]]);
            if rtype != QTYPE_OPT {
                let ttl = u32::from_be_bytes([buf[p + 4], buf[p + 5], buf[p + 6], buf[p + 7]]);
                buf[p + 4..p + 8].copy_from_slice(&ttl.saturating_sub(dec).to_be_bytes());
            }
            let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
            if p + 10 + rdlen > buf.len() {
                return;
            }
            pos = p + 10 + rdlen;
        }
    }
}

fn rewrite_response_ttl(buf: &mut [u8], new_ttl: u32) {
    if buf.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let counts = [
        u16::from_be_bytes([buf[6], buf[7]]) as usize,
        u16::from_be_bytes([buf[8], buf[9]]) as usize,
        u16::from_be_bytes([buf[10], buf[11]]) as usize,
    ];
    let mut pos = 12usize;
    for _ in 0..qdcount {
        match skip_dns_name(buf, pos) {
            Ok(p) if p + 4 <= buf.len() => pos = p + 4,
            _ => return,
        }
    }
    for count in counts {
        for _ in 0..count {
            let Ok(p) = skip_dns_name(buf, pos) else {
                return;
            };
            if p + 10 > buf.len() {
                return;
            }
            let rtype = u16::from_be_bytes([buf[p], buf[p + 1]]);
            if rtype != QTYPE_OPT {
                buf[p + 4..p + 8].copy_from_slice(&new_ttl.to_be_bytes());
            }
            let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
            if p + 10 + rdlen > buf.len() {
                return;
            }
            pos = p + 10 + rdlen;
        }
    }
}

/// Full RCODE (header low bits plus EDNS extended RCODE, so BADVERS=16 is
/// not mistaken for NOERROR) and the minimum TTL across answer, authority
/// and additional (OPT excluded). `None` if any section is malformed or
/// truncated — such responses are never cached.
fn extract_wire_response_rcode_and_min_ttl(buf: &[u8]) -> Option<(u16, Option<u32>)> {
    if buf.len() < 12 {
        return None;
    }
    let mut rcode = (buf[3] & 0x0F) as u16;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let counts = [
        u16::from_be_bytes([buf[6], buf[7]]) as usize,
        u16::from_be_bytes([buf[8], buf[9]]) as usize,
        u16::from_be_bytes([buf[10], buf[11]]) as usize,
    ];
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos).ok()?;
        if pos + 4 > buf.len() {
            return None;
        }
        pos += 4;
    }
    let mut min_ttl: Option<u32> = None;
    for count in counts {
        for _ in 0..count {
            pos = skip_dns_name(buf, pos).ok()?;
            if pos + 10 > buf.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
            let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > buf.len() {
                return None;
            }
            if rtype == QTYPE_OPT {
                rcode |= ((ttl >> 24) as u16) << 4;
            } else {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
            pos += rdlen;
        }
    }
    Some((rcode, min_ttl))
}

pub(crate) fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(anyhow!("dns: empty query host"));
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("dns: invalid label '{label}' in '{host}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_response(buf: &[u8]) -> Result<Vec<IpAddr>> {
    Ok(parse_response_with_ttl(buf)?.0)
}

fn parse_response_with_ttl(buf: &[u8]) -> Result<(Vec<IpAddr>, Option<u32>)> {
    if buf.len() < 12 {
        return Err(anyhow!("dns response too short ({} bytes)", buf.len()));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(anyhow!("dns response error rcode={rcode}"));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err(anyhow!("dns response truncated in question"));
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err(anyhow!("dns response truncated in answer header"));
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return Err(anyhow!("dns response truncated in rdata"));
        }
        if rclass == 1 {
            if rtype == QTYPE_A && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                ));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let octets: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }

    Ok((ips, min_ttl))
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= buf.len() {
            return Err(anyhow!("dns name out of bounds"));
        }
        steps += 1;
        if steps > 128 {
            return Err(anyhow!("dns name too many labels"));
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer (2 bytes) terminates this name encoding.
            if pos + 1 >= buf.len() {
                return Err(anyhow!("dns compression pointer truncated"));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            if ptr >= buf.len() {
                return Err(anyhow!("dns compression pointer out of bounds"));
            }
            return Ok(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return Err(anyhow!("dns invalid label prefix 0x{len:02x}"));
        }
        pos += 1 + (len as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_fakeip_alloc_and_reverse() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "final": "fake"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        let ip1 = client.lookup("example.com").await.unwrap();
        assert_eq!(ip1, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
        assert!(client.is_fakeip(ip1[0]));
        assert_eq!(
            client.reverse_fakeip(ip1[0]).as_deref(),
            Some("example.com")
        );

        // Same host returns same IP.
        let ip1_again = client.lookup("EXAMPLE.COM.").await.unwrap();
        assert_eq!(ip1_again, ip1);

        // Different host gets next IP.
        let ip2 = client.lookup("other.org").await.unwrap();
        assert_eq!(ip2, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3))]);
        assert_eq!(client.reverse_fakeip(ip2[0]).as_deref(), Some("other.org"));

        // Outside range is not fakeip.
        assert!(!client.is_fakeip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(client
            .reverse_fakeip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
            .is_none());
    }

    #[test]
    fn test_dns_wire_build_and_parse_roundtrip() {
        let query = build_query(0x1234, "example.com", QTYPE_A).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&query[4..6], &[0x00, 0x01]); // QDCOUNT=1

        // Build a matching DNS response packet reusing the question + compressed answer.
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT=2 (one A + one AAAA)

        // Answer 1: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 93.184.216.34
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        // Answer 2: pointer to offset 12, TYPE=AAAA(28), CLASS=IN(1), TTL=60, RDLEN=16, 2606:2800:220:1::1
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
        ]);
        resp.extend_from_slice(&v6.octets());

        let ips = parse_response(&resp).unwrap();
        assert_eq!(
            ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpAddr::V6(v6),]
        );
    }

    #[test]
    fn test_server_port_zero_means_type_default() {
        // DNS-SERVER-SHAPE-02: explicit 0 (modern server_port
        // or legacy address :0) is the upstream zero value and
        // resolves to the type default, never dials port 0.
        for (server, want) in [
            (
                json!({"type": "udp", "tag": "u", "server": "8.8.8.8",
                    "server_port": 0}),
                53,
            ),
            (
                json!({"type": "tls", "tag": "u", "server": "8.8.8.8",
                    "server_port": 0}),
                853,
            ),
            (
                json!({"type": "https", "tag": "u", "server": "8.8.8.8",
                    "server_port": 0}),
                443,
            ),
            (json!({"tag": "u", "address": "8.8.8.8:0"}), 53),
            (json!({"tag": "u", "address": "quic://dns.example:0"}), 853),
        ] {
            let client = DnsClient::new(&json!({"dns": {"servers": [server]}})).unwrap();
            let port = match &client.servers[0].kind {
                ServerKind::Udp { port, .. }
                | ServerKind::Tcp { port, .. }
                | ServerKind::Tls { port, .. }
                | ServerKind::Https { port, .. }
                | ServerKind::Quic { port, .. }
                | ServerKind::H3 { port, .. } => *port,
                _ => panic!("remote server kind expected"),
            };
            assert_eq!(port, want);
        }
    }

    #[test]
    fn test_default_client_when_dns_missing() {
        let client = DnsClient::new(&json!({})).unwrap();
        assert!(!client.is_fakeip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
    }

    #[test]
    fn test_parse_dns_query_and_truncation_safety() {
        let q = build_query(0x4242, "Sub.Example.COM", QTYPE_AAAA).unwrap();
        let (qname, qtype) = parse_dns_query(&q).unwrap();
        assert_eq!(qname, "sub.example.com");
        assert_eq!(qtype, QTYPE_AAAA);

        // Arbitrary truncated prefixes must return Err and never panic.
        for cut in 0..q.len() {
            assert!(parse_dns_query(&q[..cut]).is_err());
        }
        // Compression pointer loop must return Err and never hang.
        let mut loop_pkt = vec![0u8; 16];
        loop_pkt[5] = 1; // QDCOUNT=1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C;
        assert!(parse_dns_query(&loop_pkt).is_err());
    }

    #[cfg(unix)]
    fn bind_reuse_udp(addr: SocketAddr, peer: Option<SocketAddr>) -> std::io::Result<UdpSocket> {
        use std::os::unix::io::FromRawFd;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let SocketAddr::V4(v4) = addr else {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "v4 only",
            ));
        };
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
        let rc = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        std_sock.set_nonblocking(true)?;
        if let Some(p) = peer {
            std_sock.connect(p)?;
        }
        UdpSocket::from_std(std_sock)
    }

    async fn udp_stub_reply(sock: &UdpSocket, local: SocketAddr, data: &[u8], peer: SocketAddr) {
        if let Err(e) = sock.send_to(data, peer).await {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                #[cfg(unix)]
                if let Ok(reply) = bind_reuse_udp(local, Some(peer)) {
                    let _ = reply.send(data).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn test_exchange_udp_stub_and_lookup_with() {
        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    let resp = match qtype {
                        QTYPE_A => build_synthetic_response(
                            req,
                            q_end,
                            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))],
                            QTYPE_A,
                        ),
                        QTYPE_AAAA => build_synthetic_response(
                            req,
                            q_end,
                            &[IpAddr::V6(Ipv6Addr::LOCALHOST)],
                            QTYPE_AAAA,
                        ),
                        _ => build_synthetic_response(req, q_end, &[], qtype),
                    };
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });

        let cfg = json!({
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "stub",
                        "server": "127.0.0.1",
                        "server_port": stub_addr.port()
                    }
                ],
                "final": "stub"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        // Raw exchange forwards to UDP stub and preserves query ID.
        let q = build_query(0xBEEF, "hello.test", QTYPE_A).unwrap();
        let resp = client.exchange(&q).await.unwrap();
        assert_eq!(&resp[0..2], &[0xBE, 0xEF]);
        let ips = parse_response(&resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))]);

        // lookup_with strategies
        let v4_only = client
            .lookup_with("hello.test", Some("stub"), "ipv4_only")
            .await
            .unwrap();
        assert_eq!(v4_only, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))]);

        let v6_only = client
            .lookup_with("hello.test", Some("stub"), "ipv6_only")
            .await
            .unwrap();
        assert_eq!(v6_only, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);

        let pref_v6 = client
            .lookup_with("hello.test", None, "prefer_ipv6")
            .await
            .unwrap();
        assert_eq!(pref_v6[0], IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(pref_v6[1], IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42)));
    }

    #[test]
    fn test_fakeip_pool_evicts_oldest_when_full() {
        // /30 pool: 2 usable addresses. Third allocation evicts
        // the oldest instead of failing forever.
        let pool = FakeIpPool::from_cidr("198.18.0.0/30").unwrap();
        let a = pool.allocate("a.example").unwrap();
        let _b = pool.allocate("b.example").unwrap();
        let c = pool.allocate("c.example").unwrap();
        assert_eq!(c, a, "oldest address reused");
        assert_eq!(pool.reverse(c).as_deref(), Some("c.example"));
        // a.example now allocates again (evicting b).
        assert!(pool.allocate("a.example").is_ok());
    }

    #[tokio::test]
    async fn test_exchange_fakeip_synthetic_response() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "final": "fake"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();
        let q = build_query(0xCAFE, "fake.example.com", QTYPE_A).unwrap();
        let resp = client.exchange(&q).await.unwrap();
        assert_eq!(&resp[0..2], &[0xCA, 0xFE]);
        let ips = parse_response(&resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
        assert_eq!(
            client.reverse_fakeip(ips[0]).as_deref(),
            Some("fake.example.com")
        );

        // AAAA query on fakeip returns empty NOERROR.
        let q6 = build_query(0x1111, "fake.example.com", QTYPE_AAAA).unwrap();
        let resp6 = client.exchange(&q6).await.unwrap();
        assert_eq!(&resp6[0..2], &[0x11, 0x11]);
        assert!(parse_response(&resp6).unwrap().is_empty());
    }

    #[test]
    fn fakeip_lru_eviction_keeps_recently_used() {
        // /30 pool: exactly 2 usable addresses.
        let pool = FakeIpPool::from_cidr("198.18.0.0/30").unwrap();
        let a = pool.allocate("a.example").unwrap();
        let b = pool.allocate("b.example").unwrap();
        assert_ne!(a, b);
        // Using a (reverse lookup = connection) refreshes it: the
        // next allocation must evict b, not the in-use a.
        assert_eq!(pool.reverse(a).as_deref(), Some("a.example"));
        let c = pool.allocate("c.example").unwrap();
        assert_eq!(c, b, "LRU victim should be b");
        assert_eq!(pool.reverse(a).as_deref(), Some("a.example"));
        assert_eq!(pool.reverse(c).as_deref(), Some("c.example"));
    }

    #[tokio::test]
    async fn dns_permit_queues_briefly_instead_of_failing_fast() {
        let client = Arc::new(DnsClient::default_local());
        let held = client.sem.clone().acquire_many_owned(256).await.unwrap();
        let waiter = {
            let client = client.clone();
            tokio::spawn(async move { client.acquire_permit("lookup").await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(held);
        let permit = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("dns waiter did not wake")
            .unwrap();
        assert!(permit.is_ok(), "queued dns permit should succeed");
    }

    #[tokio::test]
    async fn dns_waiter_cap_fails_fast_beyond_bound() {
        let client = Arc::new(DnsClient::default_local());
        let _held = client.sem.clone().acquire_many_owned(256).await.unwrap();
        let _waiters_held = client
            .waiters
            .clone()
            .acquire_many_owned(DNS_MAX_WAITERS as u32)
            .await
            .unwrap();
        // No slot and no waiter room: must fail immediately, not
        // park another task for the 1s queue window.
        let got = tokio::time::timeout(Duration::from_millis(200), client.acquire_permit("lookup"))
            .await
            .expect("dns permit queued past waiter cap");
        assert!(got.is_err());
    }

    #[tokio::test]
    async fn dns_burst_beyond_old_waiter_cap_queues_not_fails() {
        // 600 concurrent lookups with every slot busy: well past
        // the old 256-waiter cap, all must queue (not fail fast)
        // and succeed once slots free within the 1s window.
        let client = Arc::new(DnsClient::default_local());
        let held = client.sem.clone().acquire_many_owned(256).await.unwrap();
        let mut tasks = Vec::new();
        for _ in 0..600 {
            let client = client.clone();
            tasks.push(tokio::spawn(async move {
                // Drop the permit at once so queued peers cycle.
                client.acquire_permit("lookup").await.map(|_| ())
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            tasks.iter().all(|t| !t.is_finished()),
            "burst waiter failed fast instead of queueing"
        );
        drop(held);
        for t in tasks {
            let got = tokio::time::timeout(Duration::from_secs(2), t)
                .await
                .expect("burst waiter never woke")
                .unwrap();
            assert!(got.is_ok(), "burst waiter errored: {got:?}");
        }
    }

    #[tokio::test]
    async fn dns_newcomer_does_not_barge_ahead_of_queued_waiter() {
        let client = Arc::new(DnsClient::default_local());
        let _held = client.sem.clone().acquire_many_owned(255).await.unwrap();
        let last = client.sem.clone().acquire_owned().await.unwrap();
        // Waiter queues for the last slot...
        let waiter = {
            let client = client.clone();
            tokio::spawn(async move { client.acquire_permit("lookup").await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        // ...the slot frees, and a newcomer arrives before the
        // waiter necessarily runs: FIFO acquire reserves the
        // slot for the waiter, so the newcomer must queue.
        drop(last);
        let newcomer = {
            let client = client.clone();
            tokio::spawn(async move { client.acquire_permit("lookup").await })
        };
        let waiter_permit = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("queued waiter never woke")
            .unwrap()
            .expect("queued waiter errored");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !newcomer.is_finished(),
            "newcomer barged ahead of the queued waiter"
        );
        drop(waiter_permit);
        let got = tokio::time::timeout(Duration::from_secs(2), newcomer)
            .await
            .expect("newcomer never woke")
            .unwrap();
        assert!(got.is_ok());
    }

    #[tokio::test]
    async fn test_dns_rules_route_fakeip_reject_predefined() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "hosts", "tag": "hosts", "predefined": {
                        "default.example": ["10.0.0.1"],
                        "refused.example": ["10.0.0.99"]
                    }},
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "rules": [
                    { "domain": ["fake.example"], "action": "route", "server": "fake" },
                    { "domain": ["refused.example"], "action": "reject", "method": "default" },
                    { "domain": ["drop.example"], "action": "reject", "method": "drop" },
                    {
                        "domain": ["pred.example"],
                        "action": "predefined",
                        "rcode": "NOERROR",
                        "answer": [
                            "pred.example. 120 IN A 10.1.2.3",
                            "pred.example. 120 IN AAAA 2001:db8::9"
                        ],
                        "ns": ["pred.example. 300 IN NS ns1.pred.example."],
                        "extra": ["ns1.pred.example. 300 IN A 10.1.2.53"]
                    },
                    {
                        "domain": ["nx.example"],
                        "action": "predefined",
                        "rcode": "NXDOMAIN"
                    }
                ],
                "final": "hosts"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        // Route to fakeip via lookup & exchange.
        let ips = client.lookup("fake.example").await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
        let q = build_query(0x1001, "fake.example", QTYPE_A).unwrap();
        let resp = client.exchange(&q).await.unwrap();
        assert_eq!(&resp[0..2], &[0x10, 0x01]);
        assert_eq!(
            parse_response(&resp).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]
        );

        // Reject default: REFUSED (rcode=5) in exchange, Err in lookup.
        let q_ref = build_query(0x1002, "refused.example", QTYPE_A).unwrap();
        let resp_ref = client.exchange(&q_ref).await.unwrap();
        assert_eq!(&resp_ref[0..2], &[0x10, 0x02]);
        assert_eq!(resp_ref[3] & 0x0F, RCODE_REFUSED);
        assert!(client.lookup("refused.example").await.is_err());

        // Explicit server_tag bypasses dns.rules[].
        let explicit = client
            .lookup_with("refused.example", Some("hosts"), "ipv4_only")
            .await
            .unwrap();
        assert_eq!(explicit, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99))]);

        // Reject drop: Err in both exchange and lookup.
        let q_drop = build_query(0x1003, "drop.example", QTYPE_A).unwrap();
        assert!(client.exchange(&q_drop).await.is_err());
        assert!(client.lookup("drop.example").await.is_err());

        // Predefined NOERROR with answer, ns, extra.
        let q_pred = build_query(0x1004, "pred.example", QTYPE_A).unwrap();
        let resp_pred = client.exchange(&q_pred).await.unwrap();
        assert_eq!(&resp_pred[0..2], &[0x10, 0x04]);
        assert_eq!(resp_pred[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp_pred[6], resp_pred[7]]), 2); // ANCOUNT
        assert_eq!(u16::from_be_bytes([resp_pred[8], resp_pred[9]]), 1); // NSCOUNT
        assert_eq!(u16::from_be_bytes([resp_pred[10], resp_pred[11]]), 1); // ARCOUNT
        let pred_ips = parse_response(&resp_pred).unwrap();
        assert_eq!(
            pred_ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                IpAddr::V6("2001:db8::9".parse().unwrap())
            ]
        );
        let lookup_pred = client.lookup("pred.example").await.unwrap();
        assert_eq!(lookup_pred, pred_ips);
        let lookup_pred_v6 = client
            .lookup_with("pred.example", None, "ipv6_only")
            .await
            .unwrap();
        assert_eq!(
            lookup_pred_v6,
            vec![IpAddr::V6("2001:db8::9".parse().unwrap())]
        );

        // Predefined NXDOMAIN.
        let q_nx = build_query(0x1005, "nx.example", QTYPE_A).unwrap();
        let resp_nx = client.exchange(&q_nx).await.unwrap();
        assert_eq!(resp_nx[3] & 0x0F, RCODE_NXDOMAIN);
        assert!(client.lookup("nx.example").await.is_err());

        // Unmatched falls through to final ("hosts").
        assert_eq!(
            client.lookup("default.example").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
        );
    }

    #[tokio::test]
    async fn test_dns_rules_matchers_suffix_keyword_regex_query_type_inbound() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "hosts", "tag": "base", "predefined": {
                        "notcorp.internal": ["10.0.0.2"],
                        "strict.test": ["10.0.0.3"],
                        "dual.test": ["10.0.0.4", "2001:db8::4"],
                        "inb.test": ["10.0.0.5"]
                    }},
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "rules": [
                    { "domain_suffix": ["corp.internal", ".strict.test"], "action": "route", "server": "fake" },
                    { "domain_keyword": ["tracker"], "action": "reject" },
                    { "domain_regex": ["^api-[0-9]+\\.svc\\.local$"], "action": "predefined", "answer": ["api.svc.local. 60 IN A 10.77.0.1"] },
                    { "query_type": ["AAAA"], "action": "reject" },
                    { "query_type": [16], "action": "predefined", "answer": ["txt.test. 60 IN TXT \"hello world\""] },
                    { "inbound": ["tun-in"], "domain": ["inb.test"], "action": "route", "server": "fake" }
                ],
                "final": "base"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        // domain_suffix
        assert!(client.is_fakeip(client.lookup("corp.internal").await.unwrap()[0]));
        assert!(client.is_fakeip(client.lookup("a.corp.internal").await.unwrap()[0]));
        assert_eq!(
            client.lookup("notcorp.internal").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );
        // Leading-dot strict subdomain suffix
        assert!(client.is_fakeip(client.lookup("sub.strict.test").await.unwrap()[0]));
        assert_eq!(
            client.lookup("strict.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))]
        );

        // domain_keyword
        assert!(client.lookup("my-tracker-01.net").await.is_err());

        // domain_regex
        assert_eq!(
            client.lookup("api-42.svc.local").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1))]
        );
        assert!(client.lookup("api-x.svc.local").await.is_err());

        // query_type AAAA rejected while A resolves cleanly (both exchange and lookup).
        let q_aaaa = build_query(0x2001, "dual.test", QTYPE_AAAA).unwrap();
        let resp_aaaa = client.exchange(&q_aaaa).await.unwrap();
        assert_eq!(resp_aaaa[3] & 0x0F, RCODE_REFUSED);
        assert!(client
            .lookup_with("dual.test", None, "ipv6_only")
            .await
            .is_err());
        assert_eq!(
            client.lookup("dual.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))]
        );

        // Numeric query_type 16 (TXT) matched in exchange.
        let q_txt = build_query(0x2002, "dual.test", QTYPE_TXT).unwrap();
        let resp_txt = client.exchange(&q_txt).await.unwrap();
        assert_eq!(resp_txt[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp_txt[6], resp_txt[7]]), 1);

        // inbound matcher only hits when caller context supplies matching inbound tag.
        assert_eq!(
            client.lookup("inb.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]
        );
        assert_eq!(
            client
                .lookup_ctx("inb.test", None, "", Some("socks-in"))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]
        );
        let tun_ips = client
            .lookup_ctx("inb.test", None, "", Some("tun-in"))
            .await
            .unwrap();
        assert!(client.is_fakeip(tun_ips[0]));

        let q_inb = build_query(0x2003, "inb.test", QTYPE_A).unwrap();
        let resp_no_inb = client.exchange(&q_inb).await.unwrap();
        assert_eq!(
            parse_response(&resp_no_inb).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]
        );
        let resp_tun = client.exchange_ctx(&q_inb, Some("tun-in")).await.unwrap();
        assert!(client.is_fakeip(parse_response(&resp_tun).unwrap()[0]));
    }

    #[tokio::test]
    async fn test_dns_rules_logical_invert_and_legacy_form() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "hosts", "tag": "base", "predefined": {
                        "safe.example": ["10.1.1.1"],
                        "ads.other": ["10.1.1.2"]
                    }},
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "rules": [
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            { "domain_suffix": ["example"] },
                            { "domain_keyword": ["ads"] }
                        ],
                        "action": "reject"
                    },
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            { "domain": ["or1.test"] },
                            { "domain": ["or2.test"] }
                        ],
                        "action": "predefined",
                        "answer": ["or.test. 60 IN A 10.2.2.2"]
                    },
                    // Legacy form: { server: "fake", ...matchers } without action
                    { "domain_suffix": ["legacy.test"], "server": "fake" },
                    // Invert rule: anything NOT matching safe.example / ads.other -> reject
                    { "domain": ["safe.example", "ads.other"], "invert": true, "action": "reject" }
                ],
                "final": "base"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        // Logical AND: both suffix=example AND keyword=ads -> rejected
        assert!(client.lookup("ads.example").await.is_err());
        // Only keyword=ads (not suffix=example) -> passes AND rule, hits base
        assert_eq!(
            client.lookup("ads.other").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2))]
        );
        // Only suffix=example -> passes AND rule, hits base
        assert_eq!(
            client.lookup("safe.example").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))]
        );

        // Logical OR
        assert_eq!(
            client.lookup("or1.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))]
        );
        assert_eq!(
            client.lookup("or2.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))]
        );

        // Legacy form routes to fakeip
        let leg = client.lookup("sub.legacy.test").await.unwrap();
        assert!(client.is_fakeip(leg[0]));

        // Invert rule rejects unmatched domain
        assert!(client.lookup("anything-else.net").await.is_err());
    }

    #[test]
    fn test_dns_validation_errors_and_strict_allowlists() {
        // Unknown top-level dns field
        let err = DnsClient::new(&json!({
            "dns": { "unknown_top": true, "servers": [{ "type": "local", "tag": "loc" }] }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("unknown_top"), "{err}");

        // Unknown dns.fakeip field
        let err = DnsClient::new(&json!({
            "dns": { "fakeip": { "bogus": 1 }, "servers": [{ "type": "local", "tag": "loc" }] }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("bogus"), "{err}");

        // reverse_mapping and optimistic explicit errors
        let err = DnsClient::new(&json!({
            "dns": { "reverse_mapping": true, "servers": [{ "type": "local", "tag": "loc" }] }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("reverse_mapping"), "{err}");

        let err = DnsClient::new(&json!({
            "dns": { "optimistic": true, "servers": [{ "type": "local", "tag": "loc" }] }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("optimistic"), "{err}");

        // Unknown rule field
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "local", "tag": "loc" }],
                "rules": [{ "domain": ["a.test"], "bogus_rule_key": 1, "server": "loc" }]
            }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("bogus_rule_key"), "{err}");

        // Unsupported rule matchers must error naming the field
        for field in [
            "rule_set_ip_cidr_match_source",
            "geosite",
            "clash_mode",
            "auth_user",
            "protocol",
            "network",
            "ip_version",
            "source_ip_cidr",
            "outbound",
        ] {
            let mut rule = serde_json::Map::new();
            rule.insert(field.into(), json!("x"));
            rule.insert("server".into(), json!("loc"));
            let err = DnsClient::new(&json!({
                "dns": {
                    "servers": [{ "type": "local", "tag": "loc" }],
                    "rules": [Value::Object(rule)]
                }
            }))
            .err()
            .unwrap_or_else(|| panic!("expected error for matcher {field}"));
            assert!(err.to_string().contains(field), "{err}");
        }

        // Unsupported rule actions (evaluate, respond)
        for act in ["evaluate", "respond"] {
            let err = DnsClient::new(&json!({
                "dns": {
                    "servers": [{ "type": "local", "tag": "loc" }],
                    "rules": [{ "domain": ["a.test"], "action": act }]
                }
            }))
            .err()
            .unwrap_or_else(|| panic!("expected error for action {act}"));
            assert!(err.to_string().contains(act), "{err}");
        }

        // Rule referencing nonexistent server tag
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "local", "tag": "loc" }],
                "rules": [{ "domain": ["a.test"], "server": "missing-srv" }]
            }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("missing-srv"), "{err}");

        // Unknown server field
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "udp", "tag": "u", "server": "127.0.0.1", "extra_junk": 1 }]
            }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("extra_junk"), "{err}");

        // Unsupported server types (quic, h3, dhcp, mdns)
        for stype in ["quic", "h3", "dhcp", "mdns"] {
            let err = DnsClient::new(&json!({
                "dns": { "servers": [{ "type": stype, "tag": "s" }] }
            }))
            .err()
            .unwrap_or_else(|| panic!("expected error for server type {stype}"));
            assert!(err.to_string().contains(stype), "{err}");
        }

        // Unsupported non-default server fields (detour is now wired for udp/tcp/tls/https,
        // rejected on local/fakeip/hosts/quic/h3).
        for (field, val) in [
            ("domain_resolver", json!("loc")),
            ("address_resolver", json!("loc")),
            ("address_strategy", json!("ipv4_only")),
            ("address_fallback_delay", json!("300ms")),
        ] {
            let mut sv = serde_json::Map::new();
            sv.insert("type".into(), json!("udp"));
            sv.insert("tag".into(), json!("u"));
            sv.insert("server".into(), json!("127.0.0.1"));
            sv.insert(field.into(), val);
            let err = DnsClient::new(&json!({
                "dns": { "servers": [Value::Object(sv)] }
            }))
            .err()
            .unwrap_or_else(|| panic!("expected error for server field {field}"));
            assert!(err.to_string().contains(field), "{err}");
        }
        // Detour accepted on udp/tcp/tls/https and rejected on local/hosts/quic/h3
        for ok_kind in ["udp", "tcp", "tls", "https"] {
            assert!(DnsClient::new(&json!({
                "dns": { "servers": [{ "type": ok_kind, "tag": "s", "server": "1.1.1.1", "detour": "warp-out" }] }
            }))
            .is_ok());
        }
        for bad_sv in [
            json!({"type": "local", "tag": "l", "detour": "warp-out"}),
            json!({"type": "hosts", "tag": "h", "detour": "warp-out"}),
            json!({"type": "quic", "tag": "q", "server": "1.1.1.1", "detour": "warp-out"}),
            json!({"type": "h3", "tag": "h3", "server": "1.1.1.1", "detour": "warp-out"}),
        ] {
            let err = DnsClient::new(&json!({ "dns": { "servers": [bad_sv] } }))
                .err()
                .unwrap();
            assert!(err.to_string().contains("detour"), "{err}");
        }
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{
                    "type": "tls",
                    "tag": "t",
                    "server": "1.1.1.1",
                    "tls": { "insecure": true }
                }]
            }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("tls"), "{err}");

        // HTTPS headers are wired and accepted
        assert!(DnsClient::new(&json!({
            "dns": {
                "servers": [{
                    "type": "https",
                    "tag": "doh",
                    "server": "1.1.1.1",
                    "headers": { "X-Custom": "val", "User-Agent": "test-agent" }
                }]
            }
        }))
        .is_ok());
    }

    #[tokio::test]
    async fn test_dns_cache_disable_capacity_and_rewrite_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let resp = match qtype {
                        QTYPE_A => build_synthetic_response_ttl(
                            req,
                            q_end,
                            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))],
                            QTYPE_A,
                            300,
                        ),
                        _ => build_synthetic_response_ttl(req, q_end, &[], qtype, 300),
                    };
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });

        // 1) Cache enabled + cache_capacity < 1024 ignored (defaults to 4096) + per-rule disable_cache + rewrite_ttl
        let cfg = json!({
            "dns": {
                "cache_capacity": 2,
                "servers": [{
                    "type": "udp",
                    "tag": "stub",
                    "server": "127.0.0.1",
                    "server_port": stub_addr.port()
                }],
                "rules": [
                    { "domain": ["nocache.test"], "server": "stub", "disable_cache": true },
                    { "domain": ["ttl.test"], "server": "stub", "rewrite_ttl": 12 }
                ],
                "final": "stub"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();
        assert_eq!(
            client.cache.capacity, DEFAULT_CACHE_CAPACITY,
            "cache_capacity < 1024 should default to 4096 per upstream sing-box"
        );

        // First lookup hits stub; second hits cache.
        let _ = client
            .lookup_with("a.test", None, "ipv4_only")
            .await
            .unwrap();
        let c1 = hits.load(Ordering::SeqCst);
        let _ = client
            .lookup_with("a.test", None, "ipv4_only")
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), c1, "expected lookup cache hit");

        // BoundedCache LRU eviction: get() refreshes recency so oldest un-accessed entry is evicted.
        {
            let mut lru: BoundedCache<String, u32> = BoundedCache::default();
            lru.insert("a".into(), 1, Duration::from_secs(60), 2);
            lru.insert("b".into(), 2, Duration::from_secs(60), 2);
            // Touch "a" -> "b" becomes LRU victim
            assert_eq!(lru.get(&"a".to_string(), false), Some(1));
            lru.insert("c".into(), 3, Duration::from_secs(60), 2);
            assert_eq!(lru.get(&"a".to_string(), false), Some(1));
            assert_eq!(lru.get(&"b".to_string(), false), None);
            assert_eq!(lru.get(&"c".to_string(), false), Some(3));
            // Saturating capacity check (usize::MAX must not overflow)
            lru.insert("d".into(), 4, Duration::from_secs(60), usize::MAX);
            assert_eq!(lru.get(&"d".to_string(), false), Some(4));
        }

        // cache_capacity >= 1024 is honoured verbatim
        let client_1024 = DnsClient::new(&json!({
            "dns": {
                "cache_capacity": 1024,
                "servers": [{ "type": "local", "tag": "loc" }]
            }
        }))
        .unwrap();
        assert_eq!(client_1024.cache.capacity, 1024);

        // Per-rule disable_cache always hits stub.
        let before_nc = hits.load(Ordering::SeqCst);
        let _ = client
            .lookup_with("nocache.test", None, "ipv4_only")
            .await
            .unwrap();
        let _ = client
            .lookup_with("nocache.test", None, "ipv4_only")
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), before_nc + 2);

        // rewrite_ttl rewrites answer TTL in exchange().
        let q_ttl = build_query(0x3001, "ttl.test", QTYPE_A).unwrap();
        let resp_ttl = client.exchange(&q_ttl).await.unwrap();
        let (_ips, parsed_ttl) = parse_response_with_ttl(&resp_ttl).unwrap();
        assert_eq!(parsed_ttl, Some(12));

        // 2) Global dns.disable_cache: true disables cache completely.
        let cfg_nc = json!({
            "dns": {
                "disable_cache": true,
                "servers": [{
                    "type": "udp",
                    "tag": "stub",
                    "server": "127.0.0.1",
                    "server_port": stub_addr.port()
                }],
                "final": "stub"
            }
        });
        let client_nc = DnsClient::new(&cfg_nc).unwrap();
        let before_gnc = hits.load(Ordering::SeqCst);
        let _ = client_nc
            .lookup_with("gnc.test", None, "ipv4_only")
            .await
            .unwrap();
        let _ = client_nc
            .lookup_with("gnc.test", None, "ipv4_only")
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), before_gnc + 2);
    }

    #[tokio::test]
    async fn test_dns_client_subnet_edns0_ecs() {
        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_bg = captured.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                cap_bg.lock().unwrap().push(req.to_vec());
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    let resp = build_synthetic_response_ttl(
                        req,
                        q_end,
                        &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10))],
                        qtype,
                        60,
                    );
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });

        let cfg = json!({
            "dns": {
                "disable_cache": true,
                "client_subnet": "203.0.113.42/24",
                "servers": [{
                    "type": "udp",
                    "tag": "stub",
                    "server": "127.0.0.1",
                    "server_port": stub_addr.port()
                }],
                "final": "stub"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();
        let q = build_query(0x4001, "ecs.test", QTYPE_A).unwrap();
        let _ = client.exchange(&q).await.unwrap();

        let pkts = captured.lock().unwrap();
        assert_eq!(pkts.len(), 1);
        let pkt = &pkts[0];
        // ARCOUNT should be 1 (OPT RR with ECS option).
        assert_eq!(u16::from_be_bytes([pkt[10], pkt[11]]), 1);
        // Verify ECS option bytes appear at the tail of the OPT RR:
        // code=8 (0x0008), len=7 (0x0007), family=1 (0x0001), src_pfx=24, scope=0, 203.0.113
        let expected_ecs = [0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 24, 0, 203, 0, 113];
        assert!(
            pkt.windows(expected_ecs.len()).any(|w| w == expected_ecs),
            "ECS option not found in wire packet: {pkt:02x?}"
        );
    }

    #[tokio::test]
    async fn test_dns_hosts_predefined_and_hosts_path() {
        let tmp_path = std::env::temp_dir().join(format!(
            "singbox_dns_hosts_test_{}_{}.hosts",
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        ));
        std::fs::write(
            &tmp_path,
            "# sample hosts file\n\
             127.0.0.55 filehost.local alias.local # inline comment\n\
             2001:db8::55 filehost.local\n",
        )
        .unwrap();

        let cfg = json!({
            "dns": {
                "servers": [{
                    "type": "hosts",
                    "tag": "h",
                    "hosts_path": tmp_path.to_str().unwrap(),
                    "predefined": {
                        "example.com": ["1.2.3.4", "2001:db8::1"]
                    }
                }],
                "final": "h"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        // Predefined lookup & exchange
        assert_eq!(
            client
                .lookup_with("example.com", None, "ipv4_only")
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
        assert_eq!(
            client
                .lookup_with("example.com", None, "ipv6_only")
                .await
                .unwrap(),
            vec![IpAddr::V6("2001:db8::1".parse().unwrap())]
        );
        let qa = build_query(0x5001, "example.com", QTYPE_A).unwrap();
        let ra = client.exchange(&qa).await.unwrap();
        assert_eq!(
            parse_response(&ra).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );

        // hosts_path lookup & exchange
        let fh = client.lookup("filehost.local").await.unwrap();
        assert_eq!(
            fh,
            vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 55)),
                IpAddr::V6("2001:db8::55".parse().unwrap())
            ]
        );
        assert_eq!(
            client.lookup("alias.local").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 55))]
        );

        // Unknown host -> NXDOMAIN in exchange, Err in lookup.
        let q_miss = build_query(0x5002, "missing.local", QTYPE_A).unwrap();
        let r_miss = client.exchange(&q_miss).await.unwrap();
        assert_eq!(r_miss[3] & 0x0F, RCODE_NXDOMAIN);
        assert!(client.lookup("missing.local").await.is_err());
    }

    #[tokio::test]
    async fn test_dns_fakeip_enabled_false_and_inet6_range() {
        // enabled: false with fakeip server -> error
        let err = DnsClient::new(&json!({
            "dns": {
                "fakeip": { "enabled": false, "inet4_range": "198.18.0.0/15" },
                "servers": [{ "type": "fakeip", "tag": "fake" }],
                "final": "fake"
            }
        }))
        .err()
        .unwrap();
        assert!(err.to_string().contains("disabled"), "{err}");

        // enabled: false without fakeip server -> ok
        assert!(DnsClient::new(&json!({
            "dns": {
                "fakeip": { "enabled": false },
                "servers": [{ "type": "local", "tag": "loc" }]
            }
        }))
        .is_ok());

        // fakeip with inet6_range allocates v6 for AAAA exchange and ipv6 lookup + reverse lookup.
        let cfg = json!({
            "dns": {
                "fakeip": {
                    "enabled": true,
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18"
                },
                "servers": [{ "type": "fakeip", "tag": "fake" }],
                "final": "fake"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        let q6 = build_query(0x6001, "v6.example.com", QTYPE_AAAA).unwrap();
        let r6 = client.exchange(&q6).await.unwrap();
        assert_eq!(&r6[0..2], &[0x60, 0x01]);
        let ips6 = parse_response(&r6).unwrap();
        let expected_v6: Ipv6Addr = "fc00::2".parse().unwrap();
        assert_eq!(ips6, vec![IpAddr::V6(expected_v6)]);
        assert!(client.is_fakeip(IpAddr::V6(expected_v6)));
        assert_eq!(
            client.reverse_fakeip(IpAddr::V6(expected_v6)).as_deref(),
            Some("v6.example.com")
        );
        assert!(!client.is_fakeip(IpAddr::V6("2001:db8::1".parse().unwrap())));

        // lookup ipv6_only and prefer_ipv6
        let v6_only = client
            .lookup_with("v6.example.com", None, "ipv6_only")
            .await
            .unwrap();
        assert_eq!(v6_only, vec![IpAddr::V6(expected_v6)]);

        let pref_v6 = client
            .lookup_with("second.example.com", None, "prefer_ipv6")
            .await
            .unwrap();
        assert_eq!(pref_v6[0], IpAddr::V6("fc00::3".parse().unwrap()));
        assert_eq!(pref_v6[1], IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(
            client
                .reverse_fakeip(IpAddr::V6("fc00::3".parse().unwrap()))
                .as_deref(),
            Some("second.example.com")
        );

        // FakeIpPoolV6 LRU eviction test (/126 has 2 usable host addresses: ::1 and ::2).
        let pool6 = FakeIpPoolV6::from_cidr("fc00::/126").unwrap();
        let a = pool6.allocate("a.v6").unwrap();
        let b = pool6.allocate("b.v6").unwrap();
        assert_ne!(a, b);
        assert_eq!(pool6.reverse(a).as_deref(), Some("a.v6"));
        let c = pool6.allocate("c.v6").unwrap();
        assert_eq!(c, b, "v6 LRU victim should be b");
        assert_eq!(pool6.reverse(c).as_deref(), Some("c.v6"));
    }

    #[tokio::test]
    async fn test_dns_reject_no_drop_throttling() {
        let cfg = json!({
            "dns": {
                "servers": [{ "type": "local", "tag": "loc" }],
                "rules": [
                    { "domain": ["throttle.test"], "action": "reject", "method": "default" },
                    { "domain": ["nodrop.test"], "action": "reject", "method": "default", "no_drop": true }
                ],
                "final": "loc"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        // no_drop=false (default): first 50 return REFUSED, 51st drops (Err).
        let q_th = build_query(0x7001, "throttle.test", QTYPE_A).unwrap();
        for i in 0..50 {
            let r = client
                .exchange(&q_th)
                .await
                .unwrap_or_else(|e| panic!("reject #{i} should return REFUSED, got {e}"));
            assert_eq!(r[3] & 0x0F, RCODE_REFUSED);
        }
        let err = client
            .exchange(&q_th)
            .await
            .expect_err("51st reject within 30s should be dropped");
        assert!(err.to_string().contains("drop"), "{err}");

        // no_drop=true: never drops even after 60 rejects.
        let q_nd = build_query(0x7002, "nodrop.test", QTYPE_A).unwrap();
        for i in 0..60 {
            let r = client
                .exchange(&q_nd)
                .await
                .unwrap_or_else(|e| panic!("no_drop reject #{i} must not drop: {e}"));
            assert_eq!(r[3] & 0x0F, RCODE_REFUSED);
        }
    }

    #[tokio::test]
    async fn test_dns_cache_key_ecs_rewrite_ttl_and_independent_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    let count = hits_bg.fetch_add(1, Ordering::SeqCst) as u8;
                    let resp = build_synthetic_response_ttl(
                        req,
                        q_end,
                        &[IpAddr::V4(Ipv4Addr::new(10, 20, 0, count + 1))],
                        qtype,
                        300,
                    );
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });

        // 1) independent_cache: false (default) shares cache across servers s1 & s2;
        //    but different ECS or different rewrite_ttl produce distinct cache keys.
        let cfg_shared = json!({
            "dns": {
                "independent_cache": false,
                "servers": [
                    { "type": "udp", "tag": "s1", "server": "127.0.0.1", "server_port": stub_addr.port() },
                    { "type": "udp", "tag": "s2", "server": "127.0.0.1", "server_port": stub_addr.port() }
                ],
                "rules": [
                    { "inbound": ["ecs1"], "domain": ["ecs-key.test"], "server": "s1", "client_subnet": "1.1.1.0/24" },
                    { "inbound": ["ecs2"], "domain": ["ecs-key.test"], "server": "s1", "client_subnet": "2.2.2.0/24" },
                    { "inbound": ["ttl10"], "domain": ["ttl-key.test"], "server": "s1", "rewrite_ttl": 10 },
                    { "inbound": ["ttl99"], "domain": ["ttl-key.test"], "server": "s1", "rewrite_ttl": 99 }
                ],
                "final": "s1"
            }
        });
        let client_shared = DnsClient::new(&cfg_shared).unwrap();
        let before = hits.load(Ordering::SeqCst);
        let ip_s1 = client_shared
            .lookup_with("shared.test", Some("s1"), "ipv4_only")
            .await
            .unwrap();
        let ip_s2 = client_shared
            .lookup_with("shared.test", Some("s2"), "ipv4_only")
            .await
            .unwrap();
        assert_eq!(ip_s1, ip_s2);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before + 1,
            "independent_cache=false must share cache between s1 and s2"
        );

        // Different ECS must NOT share cache entry.
        let before_ecs = hits.load(Ordering::SeqCst);
        let ip_e1 = client_shared
            .lookup_ctx("ecs-key.test", None, "ipv4_only", Some("ecs1"))
            .await
            .unwrap();
        let ip_e2 = client_shared
            .lookup_ctx("ecs-key.test", None, "ipv4_only", Some("ecs2"))
            .await
            .unwrap();
        assert_ne!(ip_e1, ip_e2);
        assert_eq!(hits.load(Ordering::SeqCst), before_ecs + 2);

        // Different rewrite_ttl must NOT share wire cache entry.
        let q_tk = build_query(0x7101, "ttl-key.test", QTYPE_A).unwrap();
        let r10 = client_shared
            .exchange_ctx(&q_tk, Some("ttl10"))
            .await
            .unwrap();
        let r99 = client_shared
            .exchange_ctx(&q_tk, Some("ttl99"))
            .await
            .unwrap();
        assert_eq!(parse_response_with_ttl(&r10).unwrap().1, Some(10));
        assert_eq!(parse_response_with_ttl(&r99).unwrap().1, Some(99));

        // 2) independent_cache: true keeps per-server caches separate.
        let cfg_indep = json!({
            "dns": {
                "independent_cache": true,
                "servers": [
                    { "type": "udp", "tag": "s1", "server": "127.0.0.1", "server_port": stub_addr.port() },
                    { "type": "udp", "tag": "s2", "server": "127.0.0.1", "server_port": stub_addr.port() }
                ],
                "final": "s1"
            }
        });
        let client_indep = DnsClient::new(&cfg_indep).unwrap();
        let before_ind = hits.load(Ordering::SeqCst);
        let a = client_indep
            .lookup_with("indep.test", Some("s1"), "ipv4_only")
            .await
            .unwrap();
        let b = client_indep
            .lookup_with("indep.test", Some("s2"), "ipv4_only")
            .await
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before_ind + 2,
            "independent_cache=true must separate cache entries per server"
        );
    }

    #[tokio::test]
    async fn test_dns_predefined_wildcard_owner_rewrite() {
        let cfg = json!({
            "dns": {
                "servers": [{ "type": "local", "tag": "loc" }],
                "rules": [{
                    "domain_suffix": ["wild.test"],
                    "action": "predefined",
                    "answer": ["*.wild.test. 60 IN A 10.9.9.9"]
                }],
                "final": "loc"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();
        let q = build_query(0x7201, "foo.wild.test", QTYPE_A).unwrap();
        let resp = client.exchange(&q).await.unwrap();
        assert_eq!(
            parse_response(&resp).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))]
        );
        // Parse the answer RR owner name directly from the wire response.
        let q_end = skip_dns_name(&resp, 12).unwrap() + 4;
        let (ans_owner, _) = read_dns_name(&resp, q_end).unwrap();
        assert_eq!(
            ans_owner, "foo.wild.test",
            "wildcard owner *.wild.test must be rewritten to queried qname"
        );
    }

    #[tokio::test]
    async fn test_dns_fakeip_reject_small_prefixes_and_require_range() {
        // /31, /32, /127, /128 rejected
        for cidr4 in ["198.18.0.0/31", "198.18.0.1/32"] {
            assert!(
                FakeIpPool::from_cidr(cidr4).is_err(),
                "expected {cidr4} to be rejected"
            );
        }
        for cidr6 in ["fc00::/127", "fc00::1/128"] {
            assert!(
                FakeIpPoolV6::from_cidr(cidr6).is_err(),
                "expected {cidr6} to be rejected"
            );
        }

        // Fakeip server without any range and without global dns.fakeip range -> error
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "fakeip", "tag": "fake" }],
                "final": "fake"
            }
        }))
        .err()
        .expect("fakeip server with no range must error");
        assert!(err.to_string().contains("inet4_range"), "{err}");

        // Fakeip server with only inet6_range -> works for AAAA/ipv6_only, NODATA for A
        let client6 = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "fakeip", "tag": "fake6", "inet6_range": "fc00::/120" }],
                "final": "fake6"
            }
        }))
        .unwrap();
        let qa = build_query(0x7301, "only6.test", QTYPE_A).unwrap();
        let ra = client6.exchange(&qa).await.unwrap();
        assert!(parse_response(&ra).unwrap().is_empty());
        let q6 = build_query(0x7302, "only6.test", QTYPE_AAAA).unwrap();
        let r6 = client6.exchange(&q6).await.unwrap();
        assert_eq!(
            parse_response(&r6).unwrap(),
            vec![IpAddr::V6("fc00::2".parse().unwrap())]
        );
    }

    #[test]
    fn fakeip_metadata_encode_decode_v4_only_v6_only_dual() {
        // Golden hex vectors frozen from locked upstream sing-box v1.14.11:
        // 1. v4-only (198.18.0.0/15, last_v4=198.18.0.2) -> 18B
        let m_v4 = FakeIpMetadata {
            inet4_range: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
            inet6_range: None,
            last_v4: Some(Ipv4Addr::new(198, 18, 0, 2)),
            last_v6: None,
        };
        let enc_v4 = m_v4.encode();
        assert_eq!(enc_v4.len(), 18);
        assert_eq!(
            hex::encode(&enc_v4),
            "0005c61200000f0001ff0004c61200020000"
        );
        assert_eq!(FakeIpMetadata::decode(&enc_v4).unwrap(), m_v4);

        // 2. v6-only (fc00::/18, last_v6=fc00::2) -> 42B
        let m_v6 = FakeIpMetadata {
            inet4_range: None,
            inet6_range: Some(("fc00::".parse().unwrap(), 18)),
            last_v4: None,
            last_v6: Some("fc00::2".parse().unwrap()),
        };
        let enc_v6 = m_v6.encode();
        assert_eq!(enc_v6.len(), 42);
        assert_eq!(
            hex::encode(&enc_v6),
            "0001ff0011fc0000000000000000000000000000001200000010fc000000000000000000000000000002"
        );
        assert_eq!(FakeIpMetadata::decode(&enc_v6).unwrap(), m_v6);

        // 3. dual-stack (198.18.0.0/15 + fc00::/18) -> 50B
        let m_dual = FakeIpMetadata {
            inet4_range: Some((Ipv4Addr::new(198, 18, 0, 0), 15)),
            inet6_range: Some(("fc00::".parse().unwrap(), 18)),
            last_v4: Some(Ipv4Addr::new(198, 18, 0, 2)),
            last_v6: Some("fc00::2".parse().unwrap()),
        };
        let enc_dual = m_dual.encode();
        assert_eq!(enc_dual.len(), 50);
        assert_eq!(FakeIpMetadata::decode(&enc_dual).unwrap(), m_dual);
    }

    #[tokio::test]
    async fn fakeip_v6_snapshot_restore_roundtrip() {
        let cfg = json!({
            "dns": {
                "servers": [{
                    "type": "fakeip",
                    "tag": "fake",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18"
                }],
                "final": "fake"
            }
        });
        let c1 = DnsClient::new(&cfg).unwrap();
        let ips1 = c1
            .lookup_with("alpha.test", None, "prefer_ipv6")
            .await
            .unwrap();
        assert_eq!(
            ips1,
            vec![
                IpAddr::V6("fc00::2".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))
            ]
        );
        let snap = c1.fakeip_snapshot_typed();
        assert_eq!(snap.metadata.last_v4, Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(snap.metadata.last_v6, Some("fc00::2".parse().unwrap()));
        assert_eq!(snap.v4.len(), 1);
        assert_eq!(snap.v6.len(), 1);

        // Restore into a fresh DnsClient: existing domain keeps same v4+v6,
        // and new domain allocates next cursor (.3 / ::3) without colliding.
        let c2 = DnsClient::new(&cfg).unwrap();
        let (restored, reset) = c2.restore_fakeip_typed(&snap);
        assert_eq!(restored, 2);
        assert!(!reset);
        assert_eq!(
            c2.reverse_fakeip(IpAddr::V6("fc00::2".parse().unwrap()))
                .as_deref(),
            Some("alpha.test")
        );
        assert_eq!(
            c2.reverse_fakeip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)))
                .as_deref(),
            Some("alpha.test")
        );
        let ips2 = c2
            .lookup_with("beta.test", None, "prefer_ipv6")
            .await
            .unwrap();
        assert_eq!(
            ips2,
            vec![
                IpAddr::V6("fc00::3".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3))
            ]
        );
    }

    #[tokio::test]
    async fn fakeip_cidr_change_resets_both_v4_and_v6() {
        let cfg1 = json!({
            "dns": {
                "servers": [{
                    "type": "fakeip",
                    "tag": "fake",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18"
                }],
                "final": "fake"
            }
        });
        let c1 = DnsClient::new(&cfg1).unwrap();
        let _ = c1
            .lookup_with("alpha.test", None, "prefer_ipv6")
            .await
            .unwrap();
        let snap = c1.fakeip_snapshot_typed();

        // Change ONLY inet4_range (inet6_range stays identical): upstream FakeIPReset
        // must clear BOTH v4 and v6 mappings and reset both cursors.
        let cfg2 = json!({
            "dns": {
                "servers": [{
                    "type": "fakeip",
                    "tag": "fake",
                    "inet4_range": "198.19.0.0/16",
                    "inet6_range": "fc00::/18"
                }],
                "final": "fake"
            }
        });
        let c2 = DnsClient::new(&cfg2).unwrap();
        let (restored, reset) = c2.restore_fakeip_typed(&snap);
        assert_eq!(restored, 0);
        assert!(reset, "CIDR change on v4 must trigger full v4+v6 reset");
        assert!(c2
            .reverse_fakeip(IpAddr::V6("fc00::2".parse().unwrap()))
            .is_none());
        let fresh = c2
            .lookup_with("fresh.test", None, "prefer_ipv6")
            .await
            .unwrap();
        assert_eq!(
            fresh,
            vec![
                IpAddr::V6("fc00::2".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 19, 0, 2))
            ]
        );
    }

    #[tokio::test]
    async fn test_dns_hosts_default_and_missing_explicit_error() {
        // Explicit missing path must error.
        let err = DnsClient::new(&json!({
            "dns": {
                "servers": [{
                    "type": "hosts",
                    "tag": "h",
                    "hosts_path": "/nonexistent/singbox_missing_hosts_file_12345"
                }]
            }
        }))
        .err()
        .expect("missing explicit hosts_path must error");
        assert!(err.to_string().contains("hosts_path"), "{err}");

        // Missing default file helper returns Ok (empty table).
        let mut empty = HashMap::new();
        load_hosts_file_optional(
            "/nonexistent/singbox_missing_default_hosts_12345",
            &mut empty,
        )
        .expect("missing default hosts file must not error");
        assert!(empty.is_empty());

        // Default hosts server (no hosts_path/path) loads /etc/hosts if present.
        let client = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "hosts", "tag": "h" }],
                "final": "h"
            }
        }))
        .unwrap();
        if std::path::Path::new("/etc/hosts").exists() {
            let ips = client.lookup("localhost").await.unwrap();
            assert!(
                ips.iter().any(|ip| ip.is_loopback()),
                "expected loopback for localhost from default /etc/hosts, got {ips:?}"
            );
        }
    }

    fn append_opt(query: &[u8], do_bit: bool, options: &[u8]) -> Vec<u8> {
        let mut q = query.to_vec();
        q[10] = 0;
        q[11] = 1; // ARCOUNT=1
        q.push(0); // root name
        q.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        q.extend_from_slice(&4096u16.to_be_bytes());
        q.extend_from_slice(&(if do_bit { 0x8000u32 } else { 0 }).to_be_bytes());
        q.extend_from_slice(&(options.len() as u16).to_be_bytes());
        q.extend_from_slice(options);
        q
    }

    #[test]
    fn test_dns01_wire_cacheable_edns_do_and_bypass_cases() {
        let q = build_query(0x1001, "example.com", QTYPE_A).unwrap();
        assert_eq!(query_wire_cacheable(&q, QTYPE_A), Some(None));
        assert_eq!(
            query_wire_cacheable(&append_opt(&q, true, &[]), QTYPE_A),
            Some(Some((true, 4096))),
            "EDNS DO=1 + UDP size must be captured for the cache key"
        );
        assert_eq!(
            query_wire_cacheable(&append_opt(&q, false, &[]), QTYPE_A),
            Some(Some((false, 4096))),
            "EDNS present with DO=0 differs from no-OPT"
        );
        // Non-zero EDNS version -> bypass (BADVERS answer must not be shared).
        let mut q_ver = append_opt(&q, false, &[]);
        let n = q_ver.len();
        q_ver[n - 5] = 1; // version byte in OPT TTL (ext-rcode|version|flags)
        assert_eq!(query_wire_cacheable(&q_ver, QTYPE_A), None);
        // Non-OPT record in additional (e.g. TSIG) -> bypass.
        let mut q_tsig = q.clone();
        q_tsig[11] = 1;
        q_tsig.push(0);
        q_tsig.extend_from_slice(&250u16.to_be_bytes());
        q_tsig.extend_from_slice(&255u16.to_be_bytes());
        q_tsig.extend_from_slice(&0u32.to_be_bytes());
        q_tsig.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(query_wire_cacheable(&q_tsig, QTYPE_A), None);
        // Client ECS option: response may depend on it -> bypass cache.
        let ecs_opt = [0u8, 8, 0, 7, 0, 1, 24, 0, 1, 1, 1];
        assert_eq!(
            query_wire_cacheable(&append_opt(&q, true, &ecs_opt), QTYPE_A),
            None
        );
        // Multiple questions -> bypass.
        let mut q2 = q.clone();
        q2[5] = 2;
        assert_eq!(query_wire_cacheable(&q2, QTYPE_A), None);
        // ANY / AXFR -> bypass.
        assert_eq!(query_wire_cacheable(&q, 255), None);
        assert_eq!(query_wire_cacheable(&q, 252), None);
        // Truncated OPT -> bypass, no panic.
        let mut qt = append_opt(&q, true, &[]);
        qt.truncate(qt.len() - 3);
        assert_eq!(query_wire_cacheable(&qt, QTYPE_A), None);
        assert_eq!(query_wire_cacheable(&[0u8; 5], QTYPE_A), None);
    }

    /// DNS-02: header bits outside RD/AD/CD (which are in the cache
    /// key) must bypass the wire cache in both directions — opcode
    /// above all, plus QR/AA/TC/RA/Z/RCODE, whose upstream answers
    /// may differ from a normal QUERY's.
    #[test]
    fn test_dns02_wire_cacheable_header_bits_bypass() {
        let q = build_query(0x1003, "example.com", QTYPE_A).unwrap();
        let with_flags = |flags: u16| {
            let mut v = q.clone();
            v[2..4].copy_from_slice(&flags.to_be_bytes());
            v
        };
        // RD/AD/CD in any combination stay cacheable (key carries them).
        for flags in [0x0000u16, 0x0100, 0x0020, 0x0010, 0x0130] {
            assert_eq!(
                query_wire_cacheable(&with_flags(flags), QTYPE_A),
                Some(None),
                "flags {flags:#06x} must stay cacheable"
            );
        }
        // QR, every non-zero opcode, AA, TC, RA, Z, RCODE: bypass.
        let mut bad = vec![0x8000u16, 0x0400, 0x0200, 0x0080, 0x0040];
        bad.extend((1..=15u16).map(|opcode| opcode << 11));
        bad.extend(1..=15u16);
        for flags in bad {
            assert_eq!(
                query_wire_cacheable(&with_flags(flags | 0x0100), QTYPE_A),
                None,
                "flags {:#06x} must bypass the wire cache",
                flags | 0x0100
            );
        }
        // The exchange entry point rejects non-QUERY opcodes outright.
        for opcode in 1..=15u16 {
            let err = parse_dns_query_details(&with_flags(opcode << 11))
                .unwrap_err()
                .to_string();
            assert!(err.contains("opcode"), "opcode {opcode}: {err}");
        }
    }

    /// DNS-02 regression at the exchange level: an opcode!=0 query
    /// is rejected before the cache, neither reads a primed entry
    /// nor populates one a later QUERY could hit.
    #[tokio::test]
    async fn test_dns02_exchange_opcode_rejected_and_never_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let resp = build_synthetic_response_ttl(
                        req,
                        q_end,
                        &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                        qtype,
                        300,
                    );
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });
        let client = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "udp", "tag": "s1", "server": "127.0.0.1",
                              "server_port": stub_addr.port() }],
                "final": "s1"
            }
        }))
        .unwrap();
        let q = build_query(0x2002, "opcode02.test", QTYPE_A).unwrap();
        let mut q_op = q.clone();
        // opcode=1 (IQUERY) + RD, same qname/qtype/qclass as `q`.
        q_op[2..4].copy_from_slice(&(0x0100u16 | (1 << 11)).to_be_bytes());

        // Opcode query first: rejected, upstream untouched.
        let err = client.exchange(&q_op).await.unwrap_err().to_string();
        assert!(err.contains("opcode"), "unexpected error: {err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        // Normal QUERY must go upstream (opcode query cached nothing),
        // then repeat hits the cache.
        client.exchange(&q).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        client.exchange(&q).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1, "repeat QUERY hits cache");
        // Opcode query against the primed entry: still rejected, not
        // served the cached QUERY response, upstream untouched.
        let err = client.exchange(&q_op).await.unwrap_err().to_string();
        assert!(err.contains("opcode"), "unexpected error: {err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Entry unpolluted: normal QUERY still served from cache.
        client.exchange(&q).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_dns01_decrement_response_ttls_skips_opt_and_saturates() {
        let q = build_query(0x1002, "example.com", QTYPE_A).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        resp[8..10].copy_from_slice(&1u16.to_be_bytes()); // NSCOUNT
        resp[10..12].copy_from_slice(&2u16.to_be_bytes()); // ARCOUNT (OPT + A)
        let rr = |rtype: u16, ttl: u32, rdata: &[u8]| {
            let mut v = vec![0xC0, 0x0C];
            v.extend_from_slice(&rtype.to_be_bytes());
            v.extend_from_slice(&1u16.to_be_bytes());
            v.extend_from_slice(&ttl.to_be_bytes());
            v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            v.extend_from_slice(rdata);
            v
        };
        resp.extend(rr(QTYPE_A, 300, &[1, 2, 3, 4]));
        resp.extend(rr(QTYPE_NS, 200, &[0xC0, 0x0C]));
        // OPT pseudo-RR: TTL field is ext-rcode/flags incl. DO bit.
        resp.push(0);
        resp.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        resp.extend_from_slice(&4096u16.to_be_bytes());
        resp.extend_from_slice(&0x0000_8000u32.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend(rr(QTYPE_A, 100, &[5, 6, 7, 8]));

        let mut aged = resp.clone();
        decrement_response_ttls(&mut aged, 30);
        assert_eq!(parse_response_with_ttl(&aged).unwrap().1, Some(270));
        assert!(
            aged.windows(4).any(|w| w == 170u32.to_be_bytes()),
            "authority TTL 200 must decrement to 170"
        );
        assert!(
            aged.windows(4).any(|w| w == 0x0000_8000u32.to_be_bytes()),
            "OPT TTL/flags field must be untouched"
        );
        assert!(
            aged.windows(4).any(|w| w == 70u32.to_be_bytes()),
            "additional TTL 100 must decrement to 70"
        );
        // Saturates at 0, malformed input never panics.
        decrement_response_ttls(&mut aged, 1_000_000);
        assert_eq!(parse_response_with_ttl(&aged).unwrap().1, Some(0));
        let mut junk = vec![0xFFu8; 20];
        decrement_response_ttls(&mut junk, 10);
        decrement_response_ttls(&mut [], 10);
    }

    #[test]
    fn test_dns01_wire_cache_key_separates_qclass_and_do() {
        let cache = DnsCache::new(false, false, false, 4096);
        let key = |qclass: u16, do_bit: bool| {
            (
                String::new(),
                QTYPE_A,
                qclass,
                "example.com".to_string(),
                None,
                None,
                Some((do_bit, 4096)),
                true,
                false,
                false,
                String::new(),
            )
        };
        cache.put_wire(key(1, false), vec![1, 2, 3], 300);
        assert!(cache.get_wire(&key(1, false)).is_some());
        assert!(
            cache.get_wire(&key(3, false)).is_none(),
            "QCLASS CH must not hit the IN entry"
        );
        assert!(
            cache.get_wire(&key(1, true)).is_none(),
            "DO=1 must not hit the DO=0 entry"
        );
    }

    #[tokio::test]
    async fn test_dns01_exchange_qclass_do_and_client_ecs_bypass() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[cfg(unix)]
        let sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) = parse_dns_query_details(req) {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let resp = build_synthetic_response_ttl(
                        req,
                        q_end,
                        &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
                        qtype,
                        300,
                    );
                    udp_stub_reply(&sock, stub_addr, &resp, peer).await;
                }
            }
        });
        let client = DnsClient::new(&json!({
            "dns": {
                "servers": [{ "type": "udp", "tag": "s1", "server": "127.0.0.1",
                              "server_port": stub_addr.port() }],
                "final": "s1"
            }
        }))
        .unwrap();
        let q_in = build_query(0x2001, "cache01.test", QTYPE_A).unwrap();
        client.exchange(&q_in).await.unwrap();
        client.exchange(&q_in).await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "second IN query must hit cache"
        );
        // Backdate the entry 30s: a cache hit must decrement TTL 300 -> 270
        // and still not touch upstream (DNS-01).
        {
            let mut guard = client.cache.wire.lock().unwrap();
            for entry in guard.map.values_mut() {
                entry.inserted_at -= Duration::from_secs(30);
            }
        }
        let aged = client.exchange(&q_in).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(parse_response_with_ttl(&aged).unwrap().1, Some(270));
        // Different QCLASS (CH=3): must not reuse IN entry.
        let mut q_ch = q_in.clone();
        let n = q_ch.len();
        q_ch[n - 2..].copy_from_slice(&3u16.to_be_bytes());
        client.exchange(&q_ch).await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "CH query must miss IN cache entry"
        );
        // DO=1: must not reuse DO=0 entry; repeat DO=1 hits its own entry.
        let q_do = append_opt(&q_in, true, &[]);
        client.exchange(&q_do).await.unwrap();
        client.exchange(&q_do).await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "DO=1 has its own cache entry"
        );
        // Client ECS option: bypass in both directions, every time.
        let ecs_opt = [0u8, 8, 0, 7, 0, 1, 24, 0, 1, 1, 1];
        let q_ecs = append_opt(&q_in, false, &ecs_opt);
        client.exchange(&q_ecs).await.unwrap();
        client.exchange(&q_ecs).await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            5,
            "client-ECS queries must never be served from cache"
        );
    }

    #[test]
    fn test_doh_content_type_validation() {
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12"
        )
        .is_ok());
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\ncontent-type: Application/DNS-Message; charset=binary"
        )
        .is_ok());
        assert!(
            validate_doh_content_type("HTTP/1.1 200 OK\r\nContent-Length: 12").is_err(),
            "missing Content-Type must be rejected (DOH3-01 analogue)"
        );
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8"
        )
        .is_err());
        // Duplicate Content-Type (first good, second bad) must not pass.
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Type: text/html"
        )
        .is_err());
        // obs-fold forged Content-Type must not pass.
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\nX-Foo: bar\r\n Content-Type: application/dns-message\r\nContent-Type: text/html"
        )
        .is_err());
        // Malformed parameter must not pass.
        assert!(validate_doh_content_type(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message; garbage"
        )
        .is_err());
    }

    #[test]
    fn test_doh3_doq_server_types_parse() {
        // DoQ/DoH3 are implemented (dns_quic); typed and legacy forms,
        // including uppercase schemes, must parse instead of erroring.
        for stype in ["quic", "h3"] {
            DnsClient::new(&json!({
                "dns": { "servers": [{ "type": stype, "tag": "x", "server": "127.0.0.1" }] }
            }))
            .unwrap_or_else(|e| panic!("{stype} server must parse: {e}"));
        }
        for addr in [
            "quic://127.0.0.1",
            "h3://127.0.0.1/dns-query",
            "QUIC://127.0.0.1:853",
            "H3://127.0.0.1:443",
        ] {
            DnsClient::new(&json!({
                "dns": { "servers": [{ "tag": "x", "address": addr }] }
            }))
            .unwrap_or_else(|e| panic!("{addr} must parse: {e}"));
        }
        // Still-unsupported schemes keep failing loudly.
        let err = DnsClient::new(&json!({
            "dns": { "servers": [{ "tag": "x", "address": "dhcp://auto" }] }
        }))
        .err()
        .expect("dhcp scheme must error");
        assert!(
            err.to_string().contains("unsupported dns server type"),
            "{err}"
        );
    }

    #[test]
    fn store_dns_snapshot_round_trip_restores_lookup_cache() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "x", "address": "127.0.0.1" }]
            }
        });
        let first = DnsClient::new(&cfg).unwrap();
        let key: LookupCacheKey = (
            String::new(),
            first.default_strategy.clone(),
            "store-dns.example".to_string(),
            None,
            None,
            String::new(),
        );
        let ips: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap()];
        first.cache.put_lookup(key.clone(), ips.clone(), 300);
        let snap = first.dns_cache_snapshot_json().unwrap();
        assert_eq!(snap["version"], 1);
        assert_eq!(snap["lookup"].as_array().unwrap().len(), 1);

        let second = DnsClient::new(&cfg).unwrap();
        assert_eq!(second.restore_dns_cache_json(&snap).unwrap(), 1);
        assert_eq!(second.cache.get_lookup(&key), Some(ips.clone()));

        let mut stale = snap;
        // Both timestamps in the past with inserted_at_ms <= expires_at_ms
        // (inverted timestamps are rejected as corrupt even when disable_expire=true).
        stale["lookup"][0]["inserted_at_ms"] = json!(1);
        stale["lookup"][0]["expires_at_ms"] = json!(2);
        let third = DnsClient::new(&cfg).unwrap();
        // Default config has disable_expire=false, so expired entries are dropped.
        assert_eq!(third.restore_dns_cache_json(&stale).unwrap(), 0);
        assert!(third.cache.get_lookup(&key).is_none());

        // disable_expire=true retains expired entries on restore.
        let cfg_no_expire = json!({
            "dns": {
                "servers": [{ "tag": "x", "address": "127.0.0.1" }],
                "disable_expire": true
            }
        });
        let fourth = DnsClient::new(&cfg_no_expire).unwrap();
        assert_eq!(fourth.restore_dns_cache_json(&stale).unwrap(), 1);
        assert_eq!(fourth.cache.get_lookup(&key), Some(ips));
    }

    #[test]
    fn store_dns_wire_cache_round_trip_and_corrupt_snapshots_do_not_panic() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "x", "address": "127.0.0.1" }]
            }
        });
        let first = DnsClient::new(&cfg).unwrap();
        let wkey: WireCacheKey = (
            String::new(),
            1,
            1,
            "wire.example.".to_string(),
            None,
            None,
            None,
            true,
            false,
            false,
            String::new(),
        );
        let resp_bytes = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01];
        first.cache.put_wire(wkey.clone(), resp_bytes.clone(), 600);
        let mut snap = first.dns_cache_snapshot_json().unwrap();
        assert_eq!(snap["wire"].as_array().unwrap().len(), 1);

        let second = DnsClient::new(&cfg).unwrap();
        assert_eq!(second.restore_dns_cache_json(&snap).unwrap(), 1);
        let (restored_bytes, _age) = second.cache.get_wire(&wkey).expect("wire entry restored");
        assert_eq!(restored_bytes, resp_bytes);

        // Extreme expires_at_ms (u64::MAX) must not panic Instant::add.
        snap["wire"][0]["expires_at_ms"] = json!(u64::MAX);
        let third = DnsClient::new(&cfg).unwrap();
        assert_eq!(third.restore_dns_cache_json(&snap).unwrap(), 1);
        assert!(third.cache.get_wire(&wkey).is_some());

        // Inverted timestamps (inserted > expires) are silently skipped.
        snap["wire"][0]["inserted_at_ms"] = json!(u64::MAX);
        snap["wire"][0]["expires_at_ms"] = json!(100);
        let fourth = DnsClient::new(&cfg).unwrap();
        assert_eq!(fourth.restore_dns_cache_json(&snap).unwrap(), 0);

        // Unsupported version / malformed JSON return Err without panicking.
        assert!(fourth
            .restore_dns_cache_json(&json!({"version": 99, "lookup": [], "wire": []}))
            .is_err());
        assert!(fourth.restore_dns_cache_json(&json!("corrupt")).is_err());
    }

    #[test]
    fn dns_cache_bbolt_wire_and_lookup_roundtrip() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "p1", "address": "127.0.0.1" }],
                "final": "p1"
            }
        });
        let c1 = DnsClient::new(&cfg).unwrap();

        // 1. Seed a wire A response (independent_cache=false clears server_key,
        //    but origin_server_tag="p1" must still populate dns_cache/p1).
        let q = build_query(0x1111, "wire.test", QTYPE_A).unwrap();
        let resp = build_synthetic_response_ttl(
            &q,
            q.len(),
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            QTYPE_A,
            300,
        );
        let wkey: WireCacheKey = (
            String::new(),
            QTYPE_A,
            1,
            "wire.test".into(),
            None,
            None,
            None,
            true,
            false,
            false,
            String::new(),
        );
        c1.cache
            .put_wire_tagged(wkey.clone(), "p1".into(), resp.clone(), 300);

        // 2. Seed a pure lookup entry (no wire entry) -> must synthesize RFC 1035 wire.
        c1.seed_lookup_cache_for_test(
            "lookup.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))],
            600,
        );

        let entries = c1.dns_cache_snapshot_bbolt();
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .any(|e| e.subbucket == b"p1" && e.key == b"\x00\x01wire.test."));
        assert!(entries
            .iter()
            .any(|e| e.subbucket == b"p1" && e.key == b"\x00\x01lookup.test."));

        // Restore into fresh client: both wire AND lookup paths must hit!
        let c2 = DnsClient::new(&cfg).unwrap();
        assert_eq!(c2.restore_dns_cache_bbolt(&entries), 2);
        let (got_wire, _age) = c2.cache.get_wire(&wkey).expect("wire cache hit");
        assert_eq!(got_wire, resp);
        assert_eq!(
            c2.get_lookup_cache_for_test("wire.test"),
            Some(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        );
        assert_eq!(
            c2.get_lookup_cache_for_test("lookup.test"),
            Some(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))])
        );
    }

    #[test]
    fn dns_cache_ipv4_ipv6_ecs_subbucket_keys() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "dns-tcp", "address": "127.0.0.1" }],
                "final": "dns-tcp",
                "independent_cache": true
            }
        });
        let c1 = DnsClient::new(&cfg).unwrap();
        let ecs4 = ClientSubnet::parse("1.2.3.4/24").unwrap();
        let ecs6 = ClientSubnet::parse("2001:db8:0000:0000::1/32").unwrap();
        assert_eq!(ecs4.to_cidr_string(), "1.2.3.0/24");
        assert_eq!(ecs6.to_cidr_string(), "2001:db8::/32");

        let qa = build_query(1, "ecs4.test", QTYPE_A).unwrap();
        let ra = build_synthetic_response_ttl(
            &qa,
            qa.len(),
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
            QTYPE_A,
            300,
        );
        let q6 = build_query(2, "ecs6.test", QTYPE_AAAA).unwrap();
        let r6 = build_synthetic_response_ttl(
            &q6,
            q6.len(),
            &[IpAddr::V6("2001:db8::42".parse().unwrap())],
            QTYPE_AAAA,
            300,
        );
        c1.cache.put_wire_tagged(
            (
                "dns-tcp".into(),
                QTYPE_A,
                1,
                "ecs4.test".into(),
                Some(ecs4.clone()),
                None,
                None,
                true,
                false,
                false,
                String::new(),
            ),
            "dns-tcp".into(),
            ra,
            300,
        );
        c1.cache.put_wire_tagged(
            (
                "dns-tcp".into(),
                QTYPE_AAAA,
                1,
                "ecs6.test".into(),
                Some(ecs6.clone()),
                None,
                None,
                true,
                false,
                false,
                String::new(),
            ),
            "dns-tcp".into(),
            r6,
            300,
        );

        let entries = c1.dns_cache_snapshot_bbolt();
        assert!(entries
            .iter()
            .any(|e| e.subbucket == b"dns-tcp\x001.2.3.0/24" && e.key == b"\x00\x01ecs4.test."));
        assert!(entries
            .iter()
            .any(|e| e.subbucket == b"dns-tcp\x002001:db8::/32" && e.key == b"\x00\x1cecs6.test."));

        let c2 = DnsClient::new(&cfg).unwrap();
        assert_eq!(c2.restore_dns_cache_bbolt(&entries), 2);
        assert!(c2
            .cache
            .get_wire(&(
                "dns-tcp".into(),
                QTYPE_AAAA,
                1,
                "ecs6.test".into(),
                Some(ecs6),
                None,
                None,
                true,
                false,
                false,
                String::new(),
            ))
            .is_some());
    }

    #[test]
    fn dns_cache_warp_egress_scope_never_persisted() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "p1", "address": "127.0.0.1" }],
                "final": "p1"
            }
        });
        let c = DnsClient::new(&cfg).unwrap();
        let q = build_query(1, "warp-secret.test", QTYPE_A).unwrap();
        let r = build_synthetic_response_ttl(
            &q,
            q.len(),
            &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            QTYPE_A,
            300,
        );
        // Wire entry with non-empty egress_scope (WARP/detour isolation).
        c.cache.put_wire_tagged(
            (
                String::new(),
                QTYPE_A,
                1,
                "warp-secret.test".into(),
                None,
                None,
                None,
                true,
                false,
                false,
                "warp-dual".into(),
            ),
            "p1".into(),
            r,
            300,
        );
        // Lookup entry with non-empty egress_scope.
        c.cache.put_lookup_tagged(
            (
                String::new(),
                "prefer_ipv4".into(),
                "warp-lookup.test".into(),
                None,
                None,
                "detour:proxy".into(),
            ),
            "p1".into(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            300,
        );
        assert!(
            c.dns_cache_snapshot_bbolt().is_empty(),
            "entries with non-empty egress_scope must NEVER be persisted to public dns_cache"
        );
    }

    #[test]
    fn dns_cache_malformed_wire_or_extreme_timestamp_no_panic() {
        let cfg = json!({
            "dns": {
                "servers": [{ "tag": "p1", "address": "127.0.0.1" }],
                "final": "p1"
            }
        });
        let c = DnsClient::new(&cfg).unwrap();
        let valid_q = build_query(1, "ok.test", QTYPE_A).unwrap();
        let valid_r = build_synthetic_response_ttl(
            &valid_q,
            valid_q.len(),
            &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            QTYPE_A,
            300,
        );
        let bad_entries = vec![
            // Too short key
            BboltDnsEntry {
                subbucket: b"p1".to_vec(),
                key: b"\x00".to_vec(),
                expire_unix_secs: i64::MAX,
                wire: valid_r.clone(),
            },
            // Truncated wire (< 12 bytes)
            BboltDnsEntry {
                subbucket: b"p1".to_vec(),
                key: b"\x00\x01short.test.".to_vec(),
                expire_unix_secs: i64::MAX,
                wire: vec![0, 1, 2],
            },
            // Malformed wire garbage (>= 12 bytes, corrupt pointers)
            BboltDnsEntry {
                subbucket: b"p1".to_vec(),
                key: b"\x00\x01badwire.test.".to_vec(),
                expire_unix_secs: i64::MAX,
                wire: vec![0xFF; 32],
            },
            // Negative / extreme past timestamp (expired)
            BboltDnsEntry {
                subbucket: b"p1".to_vec(),
                key: b"\x00\x01neg.test.".to_vec(),
                expire_unix_secs: i64::MIN,
                wire: valid_r.clone(),
            },
            // Extreme future timestamp (i64::MAX) -> clamped safely, no Instant overflow!
            BboltDnsEntry {
                subbucket: b"p1".to_vec(),
                key: b"\x00\x01maxts.test.".to_vec(),
                expire_unix_secs: i64::MAX,
                wire: valid_r,
            },
        ];
        // Only the valid extreme-future entry should be restored (clamped cleanly, zero panics).
        assert_eq!(c.restore_dns_cache_bbolt(&bad_entries), 1);
        assert_eq!(
            c.get_lookup_cache_for_test("maxts.test"),
            Some(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))])
        );
    }

    async fn spawn_mock_tcp_dns_server(
        ip: Option<Ipv4Addr>,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_c = hits.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let hits_in = hits_c.clone();
                tokio::spawn(async move {
                    let mut len_b = [0u8; 2];
                    if s.read_exact(&mut len_b).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_b) as usize;
                    let mut q = vec![0u8; qlen];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    hits_in.fetch_add(1, Ordering::SeqCst);
                    let Ok((_, qtype, _, q_end)) = parse_dns_query_details(&q) else {
                        return;
                    };
                    let ips: Vec<IpAddr> = match (ip, qtype) {
                        (Some(v4), QTYPE_A) => vec![IpAddr::V4(v4)],
                        _ => vec![],
                    };
                    let resp = build_synthetic_response_ttl(&q, q_end, &ips, qtype, 60);
                    let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = s.write_all(&resp).await;
                });
            }
        });
        (port, hits, task)
    }

    #[tokio::test]
    async fn dns_address_filter_12_row_truth_table() {
        // Exhaustively verify all 12 rows of upstream sing-box 1.14.11 §1.1C:
        // p1 returns test IP (1.2.3.4 or 5.6.7.8); fb returns 8.8.8.8.
        let (fb_port, _fb_hits, fb_task) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(8, 8, 8, 8))).await;
        let (p1_match_port, p1_match_hits, t1) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(1, 2, 3, 4))).await;
        let (p1_other_port, p1_other_hits, t2) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(5, 6, 7, 8))).await;

        let fb_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let ip_match = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let ip_other = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

        // Helper: run one exchange A query and check returned IP + whether p1 was queried.
        let run_case = |rule: Value, p1_port: u16, p1_hits: Arc<std::sync::atomic::AtomicUsize>, qhost: &str| {
            let qhost = qhost.to_string();
            async move {
                let before = p1_hits.load(Ordering::SeqCst);
                let cfg = json!({
                    "dns": {
                        "disable_cache": true,
                        "servers": [
                            {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
                            {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                        ],
                        "rules": [rule],
                        "final": "fb"
                    }
                });
                let c = DnsClient::new(&cfg).unwrap();
                let q = build_query(0x1234, &qhost, QTYPE_A).unwrap();
                let resp = c.exchange(&q).await.unwrap();
                let ips = parse_response(&resp).unwrap();
                let p1_called = p1_hits.load(Ordering::SeqCst) > before;
                (ips[0], p1_called)
            }
        };

        // Rows 1-4: Pure ip_cidr (no domain*), invert=false/true x ip=1.2.3.4/5.6.7.8
        let r_pure_f = json!({"ip_cidr": ["1.2.3.4/32"], "invert": false, "server": "p1"});
        let r_pure_t = json!({"ip_cidr": ["1.2.3.4/32"], "invert": true, "server": "p1"});
        assert_eq!(run_case(r_pure_f.clone(), p1_match_port, p1_match_hits.clone(), "a.test").await, (ip_match, true));
        assert_eq!(run_case(r_pure_f, p1_other_port, p1_other_hits.clone(), "a.test").await, (fb_ip, true));
        assert_eq!(run_case(r_pure_t.clone(), p1_match_port, p1_match_hits.clone(), "a.test").await, (fb_ip, true));
        assert_eq!(run_case(r_pure_t, p1_other_port, p1_other_hits.clone(), "a.test").await, (ip_other, true));

        // Rows 5-8: Mixed domain + ip_cidr, invert=false
        let r_mix_f = json!({"domain": ["hit.test"], "ip_cidr": ["1.2.3.4/32"], "invert": false, "server": "p1"});
        // dom=true -> MatchDirect (accept p1 regardless of returned IP)
        assert_eq!(run_case(r_mix_f.clone(), p1_match_port, p1_match_hits.clone(), "hit.test").await, (ip_match, true));
        assert_eq!(run_case(r_mix_f.clone(), p1_other_port, p1_other_hits.clone(), "hit.test").await, (ip_other, true));
        // dom=false -> NoMatch (skip rule, p1 NOT queried!)
        assert_eq!(run_case(r_mix_f.clone(), p1_match_port, p1_match_hits.clone(), "miss.test").await, (fb_ip, false));
        assert_eq!(run_case(r_mix_f, p1_other_port, p1_other_hits.clone(), "miss.test").await, (fb_ip, false));

        // Rows 9-12: Mixed domain + ip_cidr, invert=true
        let r_mix_t = json!({"domain": ["hit.test"], "ip_cidr": ["1.2.3.4/32"], "invert": true, "server": "p1"});
        // dom=true -> !(T || ?) == F -> NoMatch (skip rule, p1 NOT queried!)
        assert_eq!(run_case(r_mix_t.clone(), p1_match_port, p1_match_hits.clone(), "hit.test").await, (fb_ip, false));
        assert_eq!(run_case(r_mix_t.clone(), p1_other_port, p1_other_hits.clone(), "hit.test").await, (fb_ip, false));
        // dom=false -> !(F || ip_hit) == !ip_hit -> query p1, reject 1.2.3.4 (fb), accept 5.6.7.8 (p1)
        assert_eq!(run_case(r_mix_t.clone(), p1_match_port, p1_match_hits.clone(), "miss.test").await, (fb_ip, true));
        assert_eq!(run_case(r_mix_t, p1_other_port, p1_other_hits.clone(), "miss.test").await, (ip_other, true));

        fb_task.abort();
        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn dns_rule_set_inline_local_remote_ip_filter() {
        let (p1_port, _, t1) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(1, 2, 3, 4))).await;
        let (fb_port, _, t2) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(8, 8, 8, 8))).await;

        let dir = std::env::temp_dir().join(format!(
            "sb-dns-rs-local-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let rs_file = dir.join("cn.json");
        std::fs::write(
            &rs_file,
            serde_json::to_vec(&json!({
                "version": 2,
                "rules": [{"ip_cidr": ["1.2.3.0/24"]}]
            }))
            .unwrap(),
        )
        .unwrap();

        let cfg = json!({
            "dns": {
                "disable_cache": true,
                "servers": [
                    {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
                    {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                ],
                "rules": [
                    {"rule_set": ["rs_inline"], "invert": true, "server": "p1"},
                    {"rule_set": ["rs_local"], "server": "p1"}
                ],
                "final": "fb"
            },
            "route": {
                "rule_set": [
                    {"type": "inline", "tag": "rs_inline", "rules": [{"ip_cidr": ["1.2.3.4/32"]}]},
                    {"type": "local", "tag": "rs_local", "format": "source", "path": rs_file.to_str().unwrap()}
                ]
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        let eng = crate::engine::Engine::new(&cfg).unwrap();
        let dns = eng.router.dns_client();
        // Rule 0 (rs_inline invert=true) rejects 1.2.3.4 -> falls through to Rule 1 (rs_local) which accepts 1.2.3.4!
        let ips = dns.lookup_with("test.cn", None, "ipv4_only").await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);

        t1.abort();
        t2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_rule_undefined_rule_set_loud_fail() {
        let cfg = json!({
            "dns": {
                "servers": [{"tag": "loc", "type": "local"}],
                "rules": [{"rule_set": ["does-not-exist"], "server": "loc"}],
                "final": "loc"
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        let err1 = crate::validate::validate_config(&cfg).unwrap_err().to_string();
        assert!(err1.contains("does-not-exist"), "{err1}");
        let err2 = crate::engine::check(&cfg).unwrap_err().to_string();
        assert!(err2.contains("does-not-exist"), "{err2}");
        let err3 = crate::engine::Engine::new(&cfg).err().unwrap().to_string();
        assert!(err3.contains("does-not-exist"), "{err3}");
    }

    #[test]
    fn dns_rule_query_type_with_ip_cidr_rejected() {
        for field in [
            ("ip_cidr", json!(["1.2.3.4/32"])),
            ("ip_is_private", json!(true)),
            ("ip_accept_any", json!(true)),
        ] {
            let mut rule = serde_json::Map::new();
            rule.insert("query_type".into(), json!(["A"]));
            rule.insert(field.0.into(), field.1);
            rule.insert("server".into(), json!("loc"));
            let cfg = json!({
                "dns": {
                    "servers": [{"tag": "loc", "type": "local"}],
                    "rules": [Value::Object(rule)],
                    "final": "loc"
                }
            });
            let err = DnsClient::new(&cfg).err().unwrap().to_string();
            assert!(
                err.contains("match_response"),
                "expected match_response error for query_type + {}, got: {err}",
                field.0
            );
        }
    }

    #[tokio::test]
    async fn dns_rule_set_ip_cidr_accept_empty_and_ip_accept_any() {
        let (empty_port, _, t_empty) = spawn_mock_tcp_dns_server(None).await;
        let (p1_port, _, t_p1) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(9, 9, 9, 9))).await;
        let (fb_port, _, t_fb) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(8, 8, 8, 8))).await;

        // 1. rule_set_ip_cidr_accept_empty: false -> empty response from p1 rejected, falls back to fb (8.8.8.8).
        let make_empty_cfg = |accept_empty: bool| {
            json!({
                "dns": {
                    "disable_cache": true,
                    "servers": [
                        {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": empty_port},
                        {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                    ],
                    "rules": [{
                        "rule_set": ["rs_ip"],
                        "rule_set_ip_cidr_accept_empty": accept_empty,
                        "server": "p1"
                    }],
                    "final": "fb"
                },
                "route": {
                    "rule_set": [{"type": "inline", "tag": "rs_ip", "rules": [{"ip_cidr": ["1.2.3.4/32"]}]}]
                },
                "outbounds": [{"type": "direct", "tag": "direct"}]
            })
        };
        let eng_rej = crate::engine::Engine::new(&make_empty_cfg(false)).unwrap();
        let q = build_query(0x4321, "empty.test", QTYPE_A).unwrap();
        let resp_rej = eng_rej.router.dns_client().exchange(&q).await.unwrap();
        assert_eq!(
            parse_response(&resp_rej).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        );

        let eng_acc = crate::engine::Engine::new(&make_empty_cfg(true)).unwrap();
        let resp_acc = eng_acc.router.dns_client().exchange(&q).await.unwrap();
        assert!(
            parse_response(&resp_acc).unwrap().is_empty(),
            "rule_set_ip_cidr_accept_empty=true must accept empty response from p1"
        );

        // 2. ip_accept_any: true accepts any non-empty IP (9.9.9.9) from p1.
        let cfg_any = json!({
            "dns": {
                "disable_cache": true,
                "servers": [
                    {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
                    {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                ],
                "rules": [{"ip_accept_any": true, "server": "p1"}],
                "final": "fb"
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        let eng_any = crate::engine::Engine::new(&cfg_any).unwrap();
        let resp_any = eng_any.router.dns_client().exchange(&q).await.unwrap();
        assert_eq!(
            parse_response(&resp_any).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );

        t_empty.abort();
        t_p1.abort();
        t_fb.abort();
    }

    #[tokio::test]
    async fn rdrc_cache_hit_skips_upstream_dns_and_persists_rdrc2() {
        let (p1_port, p1_hits, t_p1) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(5, 6, 7, 8))).await;
        let (fb_port, fb_hits, t_fb) =
            spawn_mock_tcp_dns_server(Some(Ipv4Addr::new(8, 8, 8, 8))).await;

        let dir = std::env::temp_dir().join(format!(
            "sb-rdrc-persist-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("cache.db");

        let cfg = json!({
            "dns": {
                "servers": [
                    {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
                    {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                ],
                "rules": [
                    {"ip_cidr": ["1.2.3.4/32"], "client_subnet": "1.2.3.0/24", "server": "p1"},
                    {"domain": ["blocked.test"], "server": "fb", "disable_cache": true}
                ],
                "final": "fb"
            },
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": cache_path.to_str().unwrap(),
                    "store_rdrc": true,
                    "rdrc_timeout": "2h"
                }
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });

        let q = build_query(0x7777, "blocked.test", QTYPE_A).unwrap();
        {
            let eng = crate::engine::Engine::new(&cfg).unwrap();
            let dns = eng.router.dns_client();
            // 1st query: p1 returns 5.6.7.8 (rejected by 1.2.3.4/32), falls back to fb (8.8.8.8).
            let r1 = dns.exchange(&q).await.unwrap();
            assert_eq!(
                parse_response(&r1).unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
            );
            assert_eq!(p1_hits.load(Ordering::SeqCst), 1);
            assert_eq!(fb_hits.load(Ordering::SeqCst), 1);

            // 2nd query: RDRC hit -> p1 MUST be skipped (p1_hits stays 1!), goes straight to fb!
            let r2 = dns.exchange(&q).await.unwrap();
            assert_eq!(
                parse_response(&r2).unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
            );
            assert_eq!(p1_hits.load(Ordering::SeqCst), 1, "RDRC hit must skip p1");
            assert_eq!(fb_hits.load(Ordering::SeqCst), 2);

            eng.clash_api().unwrap().flush_persisted_cache();
        }

        // Verify on-disk bbolt `rdrc2` bucket layout: secondary bucket MUST be "p1" (NO "\x00<ecs>"!).
        let raw = std::fs::read(&cache_path).unwrap();
        let bf = crate::cache_bbolt::BboltReader::parse(&raw).unwrap();
        let rdrc2 = bf.root.get_bucket(b"rdrc2").expect("rdrc2 bucket missing");
        let p1_bucket = rdrc2
            .get_bucket(b"p1")
            .expect("rdrc2/p1 secondary bucket must be transport_tag without ECS");
        assert!(
            p1_bucket.get_value(b"\x00\x01blocked.test.").is_some(),
            "rdrc2/p1 key must be u16_be(1)||fqdn_dot"
        );
        assert_eq!(p1_bucket.get_value(b"\x00\x01blocked.test.").unwrap().len(), 8);

        // Restart fresh Engine from persisted cache.db: 3rd query MUST skip p1!
        {
            let eng2 = crate::engine::Engine::new(&cfg).unwrap();
            let r3 = eng2.router.dns_client().exchange(&q).await.unwrap();
            assert_eq!(
                parse_response(&r3).unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
            );
            assert_eq!(
                p1_hits.load(Ordering::SeqCst),
                1,
                "restored rdrc2 must skip p1 after restart"
            );
        }

        t_p1.abort();
        t_fb.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rdrc_timeout_expiry_and_capacity_eviction() {
        let cache = RdrcCache::new();
        let now_unix = (unix_time_ms() / 1000) as i64;

        // Expired entry is not rejected and is cleaned up.
        let exp_key = RdrcCache::make_key("p1", QTYPE_A, "expired.test", "");
        cache.record_rejected_with_exp(exp_key, now_unix - 10);
        assert!(!cache.is_rejected("p1", QTYPE_A, "expired.test", ""));

        // Active entry IS rejected.
        let live_key = RdrcCache::make_key("p1", QTYPE_A, "live.test", "");
        cache.record_rejected_with_exp(live_key, now_unix + 3600);
        assert!(cache.is_rejected("p1", QTYPE_A, "live.test", ""));

        // Capacity bound: inserting RDRC_MAX_ENTRIES + 50 keeps map <= RDRC_MAX_ENTRIES.
        for i in 0..(RDRC_MAX_ENTRIES + 50) {
            let k = RdrcCache::make_key("p1", QTYPE_A, &format!("cap-{i}.test"), "");
            cache.record_rejected_with_exp(k, now_unix + 3600);
        }
        let len = cache.inner.lock().unwrap().map.len();
        assert!(
            len <= RDRC_MAX_ENTRIES,
            "RDRC map len {len} exceeded cap {RDRC_MAX_ENTRIES}"
        );
    }

    #[test]
    fn rdrc_warp_egress_scope_not_persisted() {
        let cache = RdrcCache::new();
        cache.configure(Duration::from_secs(3600), true);
        // Non-empty egress_scope (WARP/detour) works in memory but never exports to rdrc2!
        let dirty_warp = cache.record_rejected("p1", QTYPE_A, "warp.test", "warp-dual");
        assert!(
            !dirty_warp,
            "WARP-scoped RDRC must not trigger public persistence"
        );
        assert!(cache.is_rejected("p1", QTYPE_A, "warp.test", "warp-dual"));
        assert!(!cache.is_rejected("p1", QTYPE_A, "warp.test", ""));
        assert!(
            cache.snapshot_bbolt().is_empty(),
            "WARP-scoped RDRC must NEVER be persisted to rdrc2"
        );

        // Public-scope entry DOES export.
        let dirty_pub = cache.record_rejected("p1", QTYPE_A, "pub.test", "");
        assert!(dirty_pub);
        let snap = cache.snapshot_bbolt();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].server_tag, "p1");
        assert_eq!(snap[0].key, b"\x00\x01pub.test.");
    }

    #[tokio::test]
    async fn rdrc_rejected_response_never_pollutes_shared_dns_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn spawn_tcp_dns(
            answer: Ipv4Addr,
            hits: Arc<AtomicUsize>,
        ) -> (u16, tokio::task::JoinHandle<()>) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = l.accept().await else {
                        break;
                    };
                    let hits = Arc::clone(&hits);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut len_buf = [0u8; 2];
                        if s.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let n = u16::from_be_bytes(len_buf) as usize;
                        let mut req = vec![0u8; n];
                        if s.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        let Ok((_, _, _, q_end)) = parse_dns_query_details(&req) else {
                            return;
                        };
                        let resp =
                            build_synthetic_response_ttl(&req, q_end, &[IpAddr::V4(answer)], 1, 600);
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        let _ = s.write_all(&framed).await;
                    });
                }
            });
            (port, h)
        }

        let p1_hits = Arc::new(AtomicUsize::new(0));
        let fb_hits = Arc::new(AtomicUsize::new(0));
        let (p1_port, t_p1) = spawn_tcp_dns(Ipv4Addr::new(5, 6, 7, 8), Arc::clone(&p1_hits)).await;
        let (fb_port, t_fb) = spawn_tcp_dns(Ipv4Addr::new(8, 8, 8, 8), Arc::clone(&fb_hits)).await;

        // independent_cache defaults to false (shared server_key = "")!
        let cfg = serde_json::json!({
            "dns": {
                "servers": [
                    {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
                    {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port}
                ],
                "rules": [
                    {"ip_cidr": ["1.2.3.4/32"], "server": "p1"}
                ],
                "final": "fb"
            },
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}
        });
        let eng = crate::engine::Engine::new(&cfg).unwrap();
        let dns = eng.router.dns_client();
        dns.configure_rdrc(Duration::from_secs(3600), true);

        // 1. Wire exchange: p1's rejected 5.6.7.8 must NOT pollute shared cache; fb's 8.8.8.8 wins!
        let q = build_query(0x3344, "rej-wire.test", QTYPE_A).unwrap();
        let r1 = dns.exchange(&q).await.unwrap();
        assert_eq!(
            parse_response(&r1).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        );
        assert_eq!(p1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 1);

        // Snapshot must contain ONLY fb's accepted response, never p1's rejected response.
        let snap = dns.dns_cache_snapshot_bbolt();
        assert_eq!(snap.len(), 1, "only fb's accepted answer should be cached");
        assert_eq!(snap[0].subbucket, b"fb");

        // 2. Lookup path (separate domain): p1's rejected 5.6.7.8 must NOT pollute shared lookup cache!
        let ips = dns
            .lookup_with("rej-lookup.test", None, "ipv4_only")
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        assert_eq!(p1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 2);

        // 3. Second lookup hits RDRC (skips p1) and returns cached fb answer (fb_hits stays 2).
        let ips2 = dns
            .lookup_with("rej-lookup.test", None, "ipv4_only")
            .await
            .unwrap();
        assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        assert_eq!(p1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 2);

        t_p1.abort();
        t_fb.abort();
    }
}
