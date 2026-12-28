//! Pure Rust DNS client supporting UDP (with TC->TCP fallback), TCP,
//! DoT (TLS), DoH (HTTPS), system `local`, and `fakeip` pool allocation.
//!
//! Implemented:
//! - `lookup()` / `lookup_with()` with strategy (`prefer_ipv4`/`prefer_ipv6`/`ipv4_only`/`ipv6_only`)
//!   and optional server tag selection.
//! - `exchange()` raw DNS wire forwarding for UDP/TCP/DoT/DoH, plus synthetic A/AAAA
//!   response generation for `fakeip` and `local` (other qtypes return empty NOERROR).
//! - `parse_dns_query()` safe RFC 1035 question parser shared with router DNS sniffing.
//!
//! NOT implemented / known limitations:
//! - No DNS response cache layer (`disable_cache` option in route resolve is accepted as a no-op).
//! - `dns.rules` DNS-level routing rules are not implemented (`exchange` uses the default server).
//! - `fakeip` supports IPv4 (`inet4_range`) only; AAAA queries receive empty NOERROR.

use crate::core::{arr, s, u};
use anyhow::{anyhow, Result};
use rand::Rng;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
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
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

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
    default_idx: usize,
    default_strategy: String,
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
}

struct DnsServer {
    tag: String,
    kind: ServerKind,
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
    FakeIp(FakeIpPool),
}

struct FakeIpPool {
    net: u32,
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
    next_ip: u32,
}

const FAKEIP_MAX_ENTRIES: usize = 65536;

impl FakeIpPool {
    fn from_cidr(cidr: &str) -> Result<Self> {
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid fakeip inet4_range: {cidr}"))?;
        let ip: Ipv4Addr = ip_s.parse()?;
        let pfx: u32 = pfx_s.parse()?;
        if pfx > 32 {
            return Err(anyhow!("invalid fakeip prefix > 32: {cidr}"));
        }
        let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
        let net = u32::from(ip) & mask;
        let broadcast = net | !mask;
        let (first_host, last_host) = if pfx <= 30 {
            (net.saturating_add(1), broadcast.saturating_sub(1))
        } else {
            (net, broadcast)
        };
        Ok(Self {
            net,
            mask,
            first_host,
            last_host,
            state: Mutex::new(FakeIpState {
                forward: HashMap::new(),
                reverse: HashMap::new(),
                order: std::collections::VecDeque::new(),
                last_use: HashMap::new(),
                use_seq: 0,
                next_ip: first_host,
            }),
        })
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
        let mut cand = st.next_ip;
        for _ in 0..total {
            let ip = Ipv4Addr::from(cand);
            if !st.reverse.contains_key(&ip) {
                st.forward.insert(key.clone(), ip);
                st.reverse.insert(ip, key.clone());
                Self::touch(&mut st, &key);
                st.next_ip = if cand >= self.last_host {
                    self.first_host
                } else {
                    cand + 1
                };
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

    /// Restore persisted mappings that fall inside this pool and do not
    /// collide. Returns how many were restored.
    fn restore(&self, map: &HashMap<String, String>) -> usize {
        let mut restored = 0;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (host, ip_s) in map {
            let Ok(ip) = ip_s.parse::<Ipv4Addr>() else { continue };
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
            restored += 1;
        }
        restored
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

impl DnsClient {
    pub fn new(cfg: &Value) -> Result<Self> {
        let Some(dns_cfg) = cfg.get("dns") else {
            return Ok(Self::default_local());
        };
        let global_fakeip_range = dns_cfg
            .get("fakeip")
            .and_then(|f| s(f, "inet4_range"))
            .unwrap_or("198.18.0.0/15");

        let mut servers = Vec::new();
        for sv in arr(dns_cfg, "servers") {
            servers.push(parse_server(sv, global_fakeip_range)?);
        }
        if servers.is_empty() {
            return Ok(Self::default_local());
        }

        let default_idx = if let Some(final_tag) = s(dns_cfg, "final").filter(|x| !x.is_empty()) {
            servers
                .iter()
                .position(|sv| sv.tag == final_tag)
                .ok_or_else(|| anyhow!("dns.final server '{final_tag}' not found"))?
        } else {
            servers
                .iter()
                .position(|sv| !matches!(sv.kind, ServerKind::FakeIp(_)))
                .unwrap_or(0)
        };

        let default_strategy = s(dns_cfg, "strategy")
            .filter(|x| !x.is_empty())
            .unwrap_or("prefer_ipv4")
            .to_ascii_lowercase();
        validate_strategy(&default_strategy)?;

        Ok(Self {
            servers,
            default_idx,
            default_strategy,
            sem: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT)),
            waiters: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_WAITERS)),
        })
    }

    fn default_local() -> Self {
        Self {
            servers: vec![DnsServer {
                tag: "local".into(),
                kind: ServerKind::Local,
            }],
            default_idx: 0,
            default_strategy: "prefer_ipv4".into(),
            sem: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT)),
            waiters: Arc::new(tokio::sync::Semaphore::new(DNS_MAX_WAITERS)),
        }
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
            if let ServerKind::FakeIp(pool) = &sv.kind {
                out.extend(pool.snapshot());
            }
        }
        out
    }

    pub fn restore_fakeip(&self, map: &HashMap<String, String>) -> usize {
        let mut n = 0;
        for sv in &self.servers {
            if let ServerKind::FakeIp(pool) = &sv.kind {
                n += pool.restore(map);
            }
        }
        n
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.lookup_with(host, None, &self.default_strategy).await
    }

    /// Resolve `host` using an optional specific server tag and DNS strategy
    /// (`prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`; empty uses client default).
    pub async fn lookup_with(
        &self,
        host: &str,
        server_tag: Option<&str>,
        strategy: &str,
    ) -> Result<Vec<IpAddr>> {
        let _permit = self.acquire_permit("lookup").await?;
        let strat = if strategy.is_empty() {
            self.default_strategy.as_str()
        } else {
            strategy
        };
        validate_strategy(strat)?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return apply_strategy(vec![ip], strat, host);
        }

        if let Some(tag) = server_tag.filter(|t| !t.is_empty()) {
            let sv = self
                .servers
                .iter()
                .find(|sv| sv.tag == tag)
                .ok_or_else(|| anyhow!("dns server '{tag}' not found"))?;
            return sv.query_with_strategy(host, strat).await;
        }

        let primary = &self.servers[self.default_idx];
        if let ServerKind::FakeIp(pool) = &primary.kind {
            if strat == "ipv6_only" {
                return Err(anyhow!(
                    "fakeip server '{}' does not support ipv6_only for {host}",
                    primary.tag
                ));
            }
            let ip = pool.allocate(host)?;
            return Ok(vec![IpAddr::V4(ip)]);
        }

        let mut last_err = match primary.query_with_strategy(host, strat).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => anyhow!(
                "dns server '{}' returned no addresses for {host}",
                primary.tag
            ),
            Err(e) => e,
        };

        for (i, sv) in self.servers.iter().enumerate() {
            if i == self.default_idx || matches!(sv.kind, ServerKind::FakeIp(_)) {
                continue;
            }
            match sv.query_with_strategy(host, strat).await {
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

    /// Forward a raw DNS query packet to the default DNS server and return the
    /// raw DNS response wire bytes (preserving the query ID).
    pub async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>> {
        let _permit = self.acquire_permit("exchange").await?;
        if query.len() < 12 {
            return Err(anyhow!(
                "dns exchange: query too short ({} bytes)",
                query.len()
            ));
        }
        let primary = &self.servers[self.default_idx];
        match &primary.kind {
            ServerKind::Udp { host, port } => {
                let mut resp = query_udp(host, *port, query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::Tcp { host, port } => {
                let mut resp = query_tcp(host, *port, query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::Tls { host, port } => {
                let mut resp = query_tls(host, *port, query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::Https {
                host,
                port,
                path,
                headers,
            } => {
                let mut resp = query_https(host, *port, path, headers, query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::Quic { host, port, tls } => {
                let target = resolve_server(host, *port).await?;
                let mut resp = crate::dns_quic::query_doq(target, host, tls, query).await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::H3 {
                host,
                port,
                path,
                headers,
                tls,
            } => {
                let target = resolve_server(host, *port).await?;
                let mut resp =
                    crate::dns_quic::query_doh3(target, host, *port, path, headers, tls, query)
                        .await?;
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                Ok(resp)
            }
            ServerKind::FakeIp(pool) => {
                let (qname, qtype, _qclass, q_end) = parse_dns_query_details(query)?;
                if qtype == QTYPE_A {
                    let ip = pool.allocate(&qname)?;
                    Ok(build_synthetic_response(
                        query,
                        q_end,
                        &[IpAddr::V4(ip)],
                        QTYPE_A,
                    ))
                } else {
                    Ok(build_synthetic_response(query, q_end, &[], qtype))
                }
            }
            ServerKind::Local => {
                let (qname, qtype, _qclass, q_end) = parse_dns_query_details(query)?;
                match qtype {
                    QTYPE_A => {
                        let ips = query_local(&qname).await?;
                        let v4s: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4()).collect();
                        Ok(build_synthetic_response(query, q_end, &v4s, QTYPE_A))
                    }
                    QTYPE_AAAA => {
                        let ips = query_local(&qname).await?;
                        let v6s: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv6()).collect();
                        Ok(build_synthetic_response(query, q_end, &v6s, QTYPE_AAAA))
                    }
                    _ => Ok(build_synthetic_response(query, q_end, &[], qtype)),
                }
            }
        }
    }

    pub fn reverse_fakeip(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        for sv in &self.servers {
            if let ServerKind::FakeIp(pool) = &sv.kind {
                if let Some(host) = pool.reverse(v4) {
                    return Some(host);
                }
            }
        }
        None
    }

    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = ip else {
            return false;
        };
        self.servers.iter().any(|sv| match &sv.kind {
            ServerKind::FakeIp(pool) => pool.contains(v4),
            _ => false,
        })
    }
}

impl DnsServer {
    async fn query_with_strategy(&self, host: &str, strategy: &str) -> Result<Vec<IpAddr>> {
        match &self.kind {
            ServerKind::Local => {
                let ips = query_local(host).await?;
                apply_strategy(ips, strategy, host)
            }
            ServerKind::FakeIp(pool) => {
                if strategy == "ipv6_only" {
                    return Err(anyhow!(
                        "fakeip server '{}' does not support ipv6_only for {host}",
                        self.tag
                    ));
                }
                Ok(vec![IpAddr::V4(pool.allocate(host)?)])
            }
            _ => match strategy {
                "ipv4_only" => {
                    let ips = self.query_qtype(host, QTYPE_A).await?;
                    apply_strategy(ips, strategy, host)
                }
                "ipv6_only" => {
                    let ips = self.query_qtype(host, QTYPE_AAAA).await?;
                    apply_strategy(ips, strategy, host)
                }
                _ => {
                    // Query A and AAAA concurrently and deduplicate.
                    let (a_res, aaaa_res) = tokio::join!(
                        self.query_qtype(host, QTYPE_A),
                        self.query_qtype(host, QTYPE_AAAA)
                    );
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
                        Err(first_err.unwrap_or_else(|| anyhow!("no A/AAAA records for {host}")))
                    } else {
                        apply_strategy(ips, strategy, host)
                    }
                }
            },
        }
    }

    async fn query_qtype(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let id: u16 = rand::thread_rng().gen();
        let req = build_query(id, host, qtype)?;
        let resp = match &self.kind {
            ServerKind::Udp { host: s, port } => query_udp(s, *port, &req).await?,
            ServerKind::Tcp { host: s, port } => query_tcp(s, *port, &req).await?,
            ServerKind::Tls { host: s, port } => query_tls(s, *port, &req).await?,
            ServerKind::Https {
                host: s,
                port,
                path,
                headers,
            } => query_https(s, *port, path, headers, &req).await?,
            ServerKind::Quic {
                host: s,
                port,
                tls,
            } => {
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
            ServerKind::Local | ServerKind::FakeIp(_) => unreachable!(),
        };
        parse_response(&resp)
    }
}

// ============================================================================
// Server config parsing (new and legacy sing-box formats)
// ============================================================================

fn parse_server(v: &Value, default_fakeip_range: &str) -> Result<DnsServer> {
    let tag = s(v, "tag").unwrap_or("").to_string();
    if let Some(kind_str) = s(v, "type") {
        let kind = match kind_str {
            "local" => ServerKind::Local,
            "fakeip" => {
                let range = s(v, "inet4_range").unwrap_or(default_fakeip_range);
                ServerKind::FakeIp(FakeIpPool::from_cidr(range)?)
            }
            "udp" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns udp server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(53) as u16;
                ServerKind::Udp { host, port }
            }
            "tcp" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns tcp server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(53) as u16;
                ServerKind::Tcp { host, port }
            }
            "tls" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns tls server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(853) as u16;
                ServerKind::Tls { host, port }
            }
            "https" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns https server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(443) as u16;
                let path = s(v, "path").unwrap_or("/dns-query").to_string();
                let headers = parse_headers(v, &tag)?;
                ServerKind::Https {
                    host,
                    port,
                    path,
                    headers,
                }
            }
            "quic" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns quic server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(853) as u16;
                let tls = parse_dns_tls(v, &tag)?;
                ServerKind::Quic { host, port, tls }
            }
            "h3" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns h3 server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(443) as u16;
                let path = s(v, "path").unwrap_or("/dns-query").to_string();
                let headers = parse_headers(v, &tag)?;
                let tls = parse_dns_tls(v, &tag)?;
                ServerKind::H3 {
                    host,
                    port,
                    path,
                    headers,
                    tls,
                }
            }
            other => return Err(anyhow!("unsupported dns server type '{other}'")),
        };
        return Ok(DnsServer { tag, kind });
    }

    // Legacy format: { tag, address }
    let addr = s(v, "address")
        .ok_or_else(|| anyhow!("dns server '{tag}' missing both type and address"))?;
    let kind = if addr == "local" {
        ServerKind::Local
    } else if addr == "fakeip" {
        let range = s(v, "inet4_range").unwrap_or(default_fakeip_range);
        ServerKind::FakeIp(FakeIpPool::from_cidr(range)?)
    } else if let Some(rest) = addr.strip_prefix("https://") {
        let split = rest.find('/').unwrap_or(rest.len());
        let (host, port) = split_host_port(&rest[..split], 443)?;
        let path = if split < rest.len() {
            rest[split..].to_string()
        } else {
            "/dns-query".to_string()
        };
        ServerKind::Https {
            host,
            port,
            path,
            headers: parse_headers(v, &tag)?,
        }
    } else if let Some(rest) = addr.strip_prefix("quic://") {
        let (host, port) = split_host_port(rest, 853)?;
        ServerKind::Quic {
            host,
            port,
            tls: parse_dns_tls(v, &tag)?,
        }
    } else if let Some(rest) = addr
        .strip_prefix("h3://")
        .or_else(|| addr.strip_prefix("http3://"))
    {
        let split = rest.find('/').unwrap_or(rest.len());
        let (host, port) = split_host_port(&rest[..split], 443)?;
        let path = if split < rest.len() {
            rest[split..].to_string()
        } else {
            "/dns-query".to_string()
        };
        ServerKind::H3 {
            host,
            port,
            path,
            headers: parse_headers(v, &tag)?,
            tls: parse_dns_tls(v, &tag)?,
        }
    } else if let Some(rest) = addr.strip_prefix("tls://") {
        let (host, port) = split_host_port(rest, 853)?;
        ServerKind::Tls { host, port }
    } else if let Some(rest) = addr.strip_prefix("tcp://") {
        let (host, port) = split_host_port(rest, 53)?;
        ServerKind::Tcp { host, port }
    } else if let Some(rest) = addr.strip_prefix("udp://") {
        let (host, port) = split_host_port(rest, 53)?;
        ServerKind::Udp { host, port }
    } else {
        let (host, port) = split_host_port(addr, 53)?;
        ServerKind::Udp { host, port }
    };
    Ok(DnsServer { tag, kind })
}

fn parse_headers(v: &Value, tag: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    match v.get("headers") {
        None | Some(Value::Null) => Ok(out),
        Some(Value::Object(map)) => {
            for (k, val) in map {
                match val {
                    Value::String(x) => out.push((k.clone(), x.clone())),
                    Value::Array(items) => {
                        for it in items {
                            let x = it.as_str().ok_or_else(|| {
                                anyhow!("dns server '{tag}': header '{k}' must be string list")
                            })?;
                            out.push((k.clone(), x.to_string()));
                        }
                    }
                    _ => {
                        return Err(anyhow!(
                            "dns server '{tag}': header '{k}' must be string or string list"
                        ))
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(anyhow!("dns server '{tag}': headers must be an object")),
    }
}

/// TLS options for DoQ/DoH3 servers. Only `enabled`, `server_name` and
/// `insecure` are wired; anything else is an explicit error, not a swallow.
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
            "enabled" | "server_name" | "insecure" => {}
            other => {
                return Err(anyhow!(
                    "dns server '{tag}': tls.{other} unsupported for quic/h3 dns in this kernel (only server_name/insecure wired)"
                ))
            }
        }
    }
    if tls.get("enabled").and_then(|x| x.as_bool()) == Some(false) {
        return Err(anyhow!(
            "dns server '{tag}': tls.enabled=false invalid for quic/h3 dns (TLS is mandatory)"
        ));
    }
    opts.server_name = s(tls, "server_name").map(|x| x.to_string());
    opts.insecure = crate::core::b(tls, "insecure");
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
        let Ok((name, next)) = read_dns_name_full(buf, pos) else { break };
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
        let tail = &after_open[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            default_port
        };
        return Ok((host, port));
    }
    // Bare IPv6 address without brackets
    if s.parse::<Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        return Ok((h.to_string(), p.parse::<u16>()?));
    }
    Ok((s.to_string(), default_port))
}

// ============================================================================
// Transports: Local / UDP / TCP / DoT / DoH
// ============================================================================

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

async fn query_udp(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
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

    // Check TC (truncated) bit in header flags byte 2 (0x02).
    if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
        return query_tcp(server, port, req).await;
    }
    Ok(buf)
}

async fn query_tcp(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let mut stream = tokio::time::timeout(DNS_TIMEOUT, TcpStream::connect(target)).await??;
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;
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

async fn query_tls(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let sni = ServerName::try_from(server.to_string())
        .map_err(|_| anyhow!("dns tls: invalid server name '{server}'"))?;
    let connector = TlsConnector::from(tls_client_config());
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;

    tokio::time::timeout(DNS_TIMEOUT, async {
        let tcp = TcpStream::connect(target).await?;
        let mut tls = connector.connect(sni, tcp).await?;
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
) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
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

    let mut http_hdr = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        req.len()
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("content-type")
        {
            continue;
        }
        http_hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    http_hdr.push_str("\r\n");

    tokio::time::timeout(DNS_TIMEOUT, async {
        let tcp = TcpStream::connect(target).await?;
        let mut tls = connector.connect(sni, tcp).await?;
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

fn build_synthetic_response(query: &[u8], q_end: usize, ips: &[IpAddr], rtype: u16) -> Vec<u8> {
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
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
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

pub(crate) fn parse_response(buf: &[u8]) -> Result<Vec<IpAddr>> {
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
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err(anyhow!("dns response truncated in answer header"));
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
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
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let octets: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }

    Ok(ips)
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
        assert_eq!(ip1, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]);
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
        assert_eq!(ip2, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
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
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]);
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
}
