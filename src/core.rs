use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Pin<Box<dyn Stream>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Addr {
    Domain(String, u16),
    Socket(SocketAddr),
}
impl Addr {
    pub fn host(&self) -> String {
        match self {
            Addr::Domain(h, _) => h.clone(),
            Addr::Socket(s) => s.ip().to_string(),
        }
    }
    pub fn port(&self) -> u16 {
        match self {
            Addr::Domain(_, p) => *p,
            Addr::Socket(s) => s.port(),
        }
    }
    /// sing-box / SOCKS address encoding: atyp + addr + port BE
    pub fn encode_socks(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Addr::Domain(h, p) => {
                v.push(3);
                v.push(h.len() as u8);
                v.extend_from_slice(h.as_bytes());
                v.extend_from_slice(&p.to_be_bytes());
            }
            Addr::Socket(SocketAddr::V4(s)) => {
                v.push(1);
                v.extend_from_slice(&s.ip().octets());
                v.extend_from_slice(&s.port().to_be_bytes());
            }
            Addr::Socket(SocketAddr::V6(s)) => {
                v.push(4);
                v.extend_from_slice(&s.ip().octets());
                v.extend_from_slice(&s.port().to_be_bytes());
            }
        }
        v
    }
    pub async fn resolve(&self) -> Result<SocketAddr> {
        match self {
            Addr::Socket(s) => Ok(*s),
            // Bounded: a hung system resolver must not pin the dial
            // task (and its pending/established permit) forever.
            Addr::Domain(h, p) => tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::net::lookup_host((h.as_str(), *p)),
            )
            .await
            .map_err(|_| anyhow!("dns resolve timeout: {h}"))??
            .next()
            .ok_or_else(|| anyhow!("dns resolve failed: {h}")),
        }
    }
}
impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Addr::Domain(h, p) => write!(f, "{h}:{p}"),
            Addr::Socket(s) => write!(f, "{s}"),
        }
    }
}

pub async fn read_socks_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Addr> {
    use tokio::io::AsyncReadExt;
    let atyp = r.read_u8().await?;
    match atyp {
        1 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        3 => {
            let len = r.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            r.read_exact(&mut h).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Domain(String::from_utf8(h)?, port))
        }
        4 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        _ => Err(anyhow!("bad address type {atyp}")),
    }
}

/// IP address family for dual-stack / split-stack routing and `EgressConstraint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => IpFamily::V4,
            IpAddr::V6(_) => IpFamily::V6,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            IpFamily::V4 => "v4",
            IpFamily::V6 => "v6",
        }
    }
}

/// Non-droppable egress security boundary carried inside [`DialContext`].
/// Any mismatch in family or egress type fails closed (never falls back to direct/default).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum EgressConstraint {
    #[default]
    Unconstrained,
    DirectOnly {
        tag: String,
    },
    TunnelOnly {
        tag: String,
    },
    FamilyBound {
        family: IpFamily,
        target: Box<EgressConstraint>,
    },
}

impl EgressConstraint {
    /// Canonical scope string used to isolate DNS caches across egress boundaries.
    pub fn cache_scope(&self) -> String {
        match self {
            Self::Unconstrained => String::new(),
            Self::DirectOnly { tag } => format!("direct:{tag}"),
            Self::TunnelOnly { tag } => format!("tunnel:{tag}"),
            Self::FamilyBound { family, target } => {
                format!("fam:{}:{}", family.as_str(), target.cache_scope())
            }
        }
    }

    /// Required IP family if this constraint is family-bound.
    pub fn required_family(&self) -> Option<IpFamily> {
        match self {
            Self::FamilyBound { family, .. } => Some(*family),
            _ => None,
        }
    }

    /// Returns true if the target constraint requires a tunnel (forbids direct).
    pub fn is_tunnel_only(&self) -> bool {
        match self {
            Self::TunnelOnly { .. } => true,
            Self::FamilyBound { target, .. } => target.is_tunnel_only(),
            _ => false,
        }
    }

    /// Verify that `ip` satisfies any `FamilyBound` constraint.
    pub fn check_ip(&self, ip: IpAddr) -> Result<()> {
        match self {
            Self::FamilyBound { family, target } => {
                let got = IpFamily::of(ip);
                if got != *family {
                    return Err(anyhow!(
                        "egress constraint violation: expected IP{}, got IP{} ({ip})",
                        match family {
                            IpFamily::V4 => "v4",
                            IpFamily::V6 => "v6",
                        },
                        match got {
                            IpFamily::V4 => "v4",
                            IpFamily::V6 => "v6",
                        }
                    ));
                }
                target.check_ip(ip)
            }
            _ => Ok(()),
        }
    }

    /// Verify that dialing via `direct` outbound `tag` is permitted.
    pub fn check_direct(&self, tag: &str) -> Result<()> {
        match self {
            Self::Unconstrained => Ok(()),
            Self::DirectOnly { tag: expected } => {
                if !expected.is_empty() && expected != tag {
                    return Err(anyhow!(
                        "egress constraint violation: DirectOnly('{expected}') forbids direct outbound '{tag}'"
                    ));
                }
                Ok(())
            }
            Self::TunnelOnly { tag: t } => Err(anyhow!(
                "egress constraint violation: TunnelOnly('{t}') forbids direct outbound '{tag}'"
            )),
            Self::FamilyBound { target, .. } => target.check_direct(tag),
        }
    }

    /// Verify that dialing via tunnel outbound `tag` is permitted.
    pub fn check_tunnel(&self, tag: &str) -> Result<()> {
        match self {
            Self::Unconstrained => Ok(()),
            Self::DirectOnly { tag: d } => Err(anyhow!(
                "egress constraint violation: DirectOnly('{d}') forbids tunnel outbound '{tag}'"
            )),
            Self::TunnelOnly { tag: expected } => {
                if !expected.is_empty()
                    && expected != tag
                    && !tag.starts_with(&format!("{expected}#"))
                {
                    return Err(anyhow!(
                        "egress constraint violation: TunnelOnly('{expected}') forbids tunnel outbound '{tag}'"
                    ));
                }
                Ok(())
            }
            Self::FamilyBound { target, .. } => target.check_tunnel(tag),
        }
    }
}

/// Context propagated across route decisions, DNS lookups, Happy Eyeballs races,
/// and TCP/UDP dials so [`EgressConstraint`] is never lost.
#[derive(Clone, Debug, Default)]
pub struct DialContext {
    pub constraint: EgressConstraint,
    pub inbound_tag: Option<String>,
    pub original_domain: Option<String>,
    pub is_bootstrap: bool,
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> &str;
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream>;
    /// Dial TCP carrying an explicit [`DialContext`].
    /// Fail-closed default (C3): refuses any non-`Unconstrained` [`EgressConstraint`]
    /// so an outbound that has not explicitly implemented constraint checks cannot silently
    /// drop security boundaries.
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        if ctx.constraint != EgressConstraint::Unconstrained {
            return Err(anyhow!(
                "outbound '{}' (type '{}') does not implement egress-constrained dial_tcp_ctx (fail-closed for {:?})",
                self.tag(),
                self.kind(),
                ctx.constraint
            ));
        }
        self.dial_tcp(dest).await
    }
    /// UDP: send one datagram, receive replies via callback channel semantics:
    /// default unsupported.
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!("udp not supported by outbound {}", self.tag()))
    }
    /// Dial UDP carrying an explicit [`DialContext`].
    /// Fail-closed default (C3): refuses any non-`Unconstrained` [`EgressConstraint`].
    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        if ctx.constraint != EgressConstraint::Unconstrained {
            return Err(anyhow!(
                "outbound '{}' (type '{}') does not implement egress-constrained dial_udp_ctx (fail-closed for {:?})",
                self.tag(),
                self.kind(),
                ctx.constraint
            ));
        }
        self.dial_udp(dest).await
    }
    /// Attach engine DNS client so outbounds like `Direct` and `WarpOutbound`
    /// resolve domains through controlled DNS rather than bypassing to system lookup.
    fn attach_dns(&self, _dns: Arc<crate::dns::DnsClient>) {}
    /// Endpoint-style outbounds (WireGuard) that also accept inbound
    /// traffic get the router attached after engine construction so
    /// peer-initiated packets can be routed like an inbound.
    fn attach_router(&self, _router: std::sync::Arc<crate::route::Router>) {}
    /// Start listening eagerly (endpoint with listen_port) even if no
    /// dial has happened yet.
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    /// True for endpoint servers that serve without any inbound
    /// (WireGuard endpoint with listen_port / endpoint-less peer).
    fn is_endpoint_server(&self) -> bool {
        false
    }
    /// Member tags for group outbounds (`selector`, `urltest`).
    fn group_all(&self) -> Option<Vec<String>> {
        None
    }
    /// Currently active member tag for group outbounds, if accessible.
    fn group_now(&self) -> Option<String> {
        None
    }
    /// Switch active member tag for mutable group outbounds (`selector`).
    /// Returns `None` when the outbound does not support manual selection.
    fn group_select(&self, _tag: &str) -> Option<Result<()>> {
        None
    }
    /// Optional custom summary line for `sing-box check` (e.g. warp compilation expansion).
    fn check_summary(&self) -> Option<String> {
        None
    }
    /// Optional per-outbound TCP dial timeout override. `None` uses the default 60s
    /// caller-side bound; `TorOutbound` overrides this to cover `bootstrap_timeout`.
    fn dial_timeout(&self) -> Option<std::time::Duration> {
        None
    }
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()>;
    async fn recv(&self) -> Result<(Addr, Vec<u8>)>;
}

pub type OutboundRef = Arc<dyn Outbound>;

/// Wrapper preserving a router-resolved destination (`RuleAction::Resolve`) for UDP sessions
/// when the caller continues sending packets addressed to the original domain `Addr`.
struct ResolvedDestUdpSession {
    inner: Box<dyn UdpSession>,
    orig_dest: Addr,
    resolved_dest: Addr,
}

#[async_trait]
impl UdpSession for ResolvedDestUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if dest == &self.orig_dest {
            self.inner.send(&self.resolved_dest, data).await
        } else {
            self.inner.send(dest, data).await
        }
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.inner.recv().await
    }
}

/// Dial a UDP session using `final_dest` and `ctx`, automatically remapping sends to `orig_dest`
/// onto `final_dest` if `RuleAction::Resolve` rewrote the destination address.
pub async fn dial_udp_routed(
    ob: &OutboundRef,
    orig_dest: &Addr,
    final_dest: &Addr,
    ctx: &DialContext,
) -> Result<Box<dyn UdpSession>> {
    let sess = ob.dial_udp_ctx(final_dest, ctx).await?;
    if orig_dest != final_dest {
        Ok(Box::new(ResolvedDestUdpSession {
            inner: sess,
            orig_dest: orig_dest.clone(),
            resolved_dest: final_dest.clone(),
        }))
    } else {
        Ok(sess)
    }
}

#[derive(Default, Clone)]
pub struct Registry {
    pub outbounds: HashMap<String, OutboundRef>,
    pub order: Vec<String>,
}
impl Registry {
    pub fn get(&self, tag: &str) -> Result<OutboundRef> {
        // Every outbound handed out (route decisions, detours,
        // selector members) is deadline-wrapped: no caller can
        // forget the dial bound and pin a permit/task forever on a
        // hung handshake.
        self.outbounds
            .get(tag)
            .cloned()
            .map(wrap_timed)
            .ok_or_else(|| anyhow!("outbound not found: {tag}"))
    }
    pub fn first(&self) -> Result<OutboundRef> {
        let t = self.order.first().ok_or_else(|| anyhow!("no outbounds"))?;
        self.get(t)
    }
}

// config helpers
/// Checked seconds -> Duration (negative/NaN/inf are config errors,
/// never panics).
pub fn duration_from_secs_f64(secs: f64) -> Result<std::time::Duration> {
    std::time::Duration::try_from_secs_f64(secs).map_err(|_| anyhow!("bad duration seconds {secs}"))
}

/// Parse a Go-style duration ("300ms", "5s", "1m30s", "2h45m") or a
/// plain number of seconds. Negative/non-finite values error.
pub fn parse_go_duration(s: &str) -> Result<std::time::Duration> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    if let Ok(n) = s.parse::<f64>() {
        return duration_from_secs_f64(n);
    }
    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or_else(|| anyhow!("bad duration '{s}'"))?;
        if num_len == 0 {
            return Err(anyhow!("bad duration '{s}'"));
        }
        let (num, tail) = rest.split_at(num_len);
        let (mult, consumed) = if let Some(t) = tail.strip_prefix("ms") {
            (0.001, tail.len() - t.len())
        } else if let Some(t) = tail.strip_prefix("us") {
            (0.000001, tail.len() - t.len())
        } else if let Some(t) = tail.strip_prefix('s') {
            (1.0, tail.len() - t.len())
        } else if let Some(t) = tail.strip_prefix('m') {
            (60.0, tail.len() - t.len())
        } else if let Some(t) = tail.strip_prefix('h') {
            (3600.0, tail.len() - t.len())
        } else {
            return Err(anyhow!("bad duration '{s}'"));
        };
        total += num
            .parse::<f64>()
            .map_err(|_| anyhow!("bad duration '{s}'"))?
            * mult;
        rest = &tail[consumed..];
    }
    duration_from_secs_f64(total)
}

/// Parse a Go `time.ParseDuration` / sing-box `badoption.Duration` string into
/// signed nanoseconds (`i64`, matching Go's `time.Duration`).
///
/// Accepts an optional leading `+` or `-` sign, unitless `"0"` / `"+0"` / `"-0"`,
/// fractional components (`"0.5s"`, `".5s"`, `"5.s"`), and units
/// `ns`, `us`/`µs`/`μs`, `ms`, `s`, `m`, `h`, `d`.
/// Rejects empty strings, whitespace, unitless non-zero numbers, duplicate
/// signs, missing digits, unknown units, and `i64` nanosecond overflow.
pub fn parse_go_duration_signed_nanos(s: &str) -> Result<i64> {
    if s.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    let (neg, mut rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return Err(anyhow!("bad duration '{s}'"));
    }
    if rest == "0" {
        return Ok(0);
    }

    let max_mag: u128 = if neg {
        (i64::MAX as u128) + 1
    } else {
        i64::MAX as u128
    };

    let mut total_ns: u128 = 0;
    while !rest.is_empty() {
        let first = rest.as_bytes()[0];
        if !(first.is_ascii_digit() || first == b'.') {
            return Err(anyhow!("bad duration '{s}'"));
        }
        let int_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        let int_str = &rest[..int_len];
        rest = &rest[int_len..];

        let mut int_val: u128 = 0;
        for b in int_str.bytes() {
            int_val = int_val
                .checked_mul(10)
                .and_then(|v| v.checked_add(u128::from(b - b'0')))
                .ok_or_else(|| anyhow!("duration overflow '{s}'"))?;
            if int_val > max_mag {
                return Err(anyhow!("duration overflow '{s}'"));
            }
        }

        let mut frac_val: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut frac_digits = 0usize;
        if let Some(after_dot) = rest.strip_prefix('.') {
            let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
            let frac_str = &after_dot[..frac_len];
            frac_digits = frac_len;
            rest = &after_dot[frac_len..];
            for b in frac_str.bytes() {
                if frac_scale < 1_000_000_000_000_000_000 {
                    frac_val = frac_val * 10 + u128::from(b - b'0');
                    frac_scale *= 10;
                }
            }
        }

        if int_len == 0 && frac_digits == 0 {
            return Err(anyhow!("bad duration '{s}'"));
        }

        let unit_len = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        if unit_len == 0 {
            return Err(anyhow!("missing unit in duration '{s}'"));
        }
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];

        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            "d" => 86_400 * 1_000_000_000,
            _ => return Err(anyhow!("unknown duration unit '{unit}' in '{s}'")),
        };

        let int_ns = int_val
            .checked_mul(unit_ns)
            .ok_or_else(|| anyhow!("duration overflow '{s}'"))?;
        if int_ns > max_mag {
            return Err(anyhow!("duration overflow '{s}'"));
        }
        let frac_ns = (frac_val * unit_ns) / frac_scale;
        let part_ns = int_ns
            .checked_add(frac_ns)
            .ok_or_else(|| anyhow!("duration overflow '{s}'"))?;
        total_ns = total_ns
            .checked_add(part_ns)
            .ok_or_else(|| anyhow!("duration overflow '{s}'"))?;
        if total_ns > max_mag {
            return Err(anyhow!("duration overflow '{s}'"));
        }
    }

    if neg {
        if total_ns == 0 {
            Ok(0)
        } else if total_ns == (i64::MAX as u128) + 1 {
            Ok(i64::MIN)
        } else {
            Ok(-(total_ns as i64))
        }
    } else {
        Ok(total_ns as i64)
    }
}

pub fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}
pub fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(|x| x.as_u64())
}
pub fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Strict variants of `b`/`u`/`s` for config validation: absent or
/// `null` keeps the default, but a present field of the wrong JSON
/// type is a loud error instead of being silently treated as the
/// default. This matters most for unimplemented-field gates, where
/// e.g. `"auto_redirect": "true"` (string) must not bypass the
/// loud-fail that `"auto_redirect": true` triggers (upstream Go JSON
/// decoding would reject the wrong type outright). `ctx` names the
/// owning config object for the error message (e.g. `"tun"`).
pub fn b_strict(v: &Value, k: &str, ctx: &str) -> Result<bool> {
    if !v.is_object() && !v.is_null() {
        return Err(anyhow!(
            "{ctx} must be an object, got {} {v}",
            json_type_name(v)
        ));
    }
    match v.get(k) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(x)) => Ok(*x),
        Some(other) => Err(anyhow!(
            "{ctx} {k} must be a boolean, got {} {other}",
            json_type_name(other)
        )),
    }
}
pub fn u_strict(v: &Value, k: &str, ctx: &str) -> Result<Option<u64>> {
    if !v.is_object() && !v.is_null() {
        return Err(anyhow!(
            "{ctx} must be an object, got {} {v}",
            json_type_name(v)
        ));
    }
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => x.as_u64().map(Some).ok_or_else(|| {
            anyhow!(
                "{ctx} {k} must be a non-negative integer, got {} {x}",
                json_type_name(x)
            )
        }),
    }
}
pub fn s_strict<'a>(v: &'a Value, k: &str, ctx: &str) -> Result<Option<&'a str>> {
    if !v.is_object() && !v.is_null() {
        return Err(anyhow!(
            "{ctx} must be an object, got {} {v}",
            json_type_name(v)
        ));
    }
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) => Ok(Some(x.as_str())),
        Some(other) => Err(anyhow!(
            "{ctx} {k} must be a string, got {} {other}",
            json_type_name(other)
        )),
    }
}
pub fn arr<'a>(v: &'a Value, k: &str) -> Vec<&'a Value> {
    v.get(k)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// Strict array variant of `arr`: absent/`null` is empty, a present
/// non-array is a loud error instead of silently reading as empty.
pub fn arr_strict<'a>(v: &'a Value, k: &str, ctx: &str) -> Result<Vec<&'a Value>> {
    if !v.is_object() && !v.is_null() {
        return Err(anyhow!(
            "{ctx} must be an object, got {} {v}",
            json_type_name(v)
        ));
    }
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => Ok(a.iter().collect()),
        Some(other) => Err(anyhow!(
            "{ctx} {k} must be an array, got {} {other}",
            json_type_name(other)
        )),
    }
}

/// Strict unsigned field with an inclusive value range, checked
/// *before* any narrowing cast so oversized values cannot wrap into
/// the valid range (e.g. mtu 4294968796 wrapping to 1500 via `as u32`,
/// port 65537 wrapping to 1 via `as u16`).
pub fn u_strict_range(v: &Value, k: &str, ctx: &str, min: u64, max: u64) -> Result<Option<u64>> {
    match u_strict(v, k, ctx)? {
        None => Ok(None),
        Some(x) if (min..=max).contains(&x) => Ok(Some(x)),
        Some(x) => Err(anyhow!("{ctx} {k} must be in {min}..={max}, got {x}")),
    }
}

/// Strict u16 field (ports and other uint16 config values): wrong
/// type or a value above 65535 is a loud error, never a wrap.
pub fn u16_strict(v: &Value, k: &str, ctx: &str) -> Result<Option<u16>> {
    Ok(u_strict_range(v, k, ctx, 0, u16::MAX as u64)?.map(|x| x as u16))
}

/// True when `host` contains whitespace or control characters,
/// which no IP/domain/authority host may carry (they would only
/// fail at dial/header time, or smuggle header structure).
pub fn host_contains_ws_or_control(host: &str) -> bool {
    host.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Bare config host (IP or domain, no brackets, no port, no
/// userinfo/path): a valid IPv4 or bare IPv6 address, or a
/// syntactically valid domain name. Shared by `server_addr`,
/// `validate_config`, the WG endpoint/address parsers, handshake
/// servers and the mieru/DNS server fields so every path rejects
/// the same garbage hosts (HOST-WS-01, HOST-FORMAT-01):
/// `user@host`, `host/path` and `host:bad` (an embedded port in a
/// bare-host field) reject at parse time instead of failing at
/// dial time. URL/authority callers must split userinfo, port and
/// brackets first and pass only the host part; an unbracketed
/// authority host must additionally carry no `:` (a bare IPv6 is
/// only valid where the field itself is the whole host).
///
/// Domain rules: LDH labels (ASCII letters/digits/hyphen, 1..=63
/// bytes, no leading/trailing hyphen) joined by dots, total
/// <= 253 bytes, one optional trailing root dot. The final label
/// must not be all digits, so malformed IPv4 forms (`999.1.1.1`,
/// `1.2.3`) reject instead of being dialed as domains. IDN names
/// must use their punycode (`xn--`) form, as in TLS SNI.
pub fn is_valid_bare_host(host: &str) -> bool {
    if host.is_empty() || host.contains(['[', ']']) || host_contains_ws_or_control(host) {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let mut labels = name.split('.').peekable();
    while let Some(label) = labels.next() {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if labels.peek().is_none() && label.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Inbound `listen` address: an IP literal (upstream sing-box
/// `netip.Addr`), never a hostname/userinfo/path. Absent/null/empty
/// is the zero value and falls back to the caller's default, like
/// every other explicit-default field. Shared by `validate_config`
/// and every inbound builder/serve parser so a garbage listen
/// (`user@host`, `localhost`, `[::1]`) rejects at check time on
/// all paths instead of failing at bind time (HOST-FORMAT-02).
pub fn parse_listen_ip(v: &Value, ctx: &str, default: &str) -> Result<std::net::IpAddr> {
    let listen = s_strict(v, "listen", ctx)?
        .filter(|x| !x.is_empty())
        .unwrap_or(default);
    listen
        .parse()
        .map_err(|_| anyhow!("{ctx}: listen '{listen}' is not a valid IP address"))
}

/// TLS SNI / cert name format, using the exact parser the runtime
/// hands the name to (`rustls::pki_types::ServerName`): a DNS name
/// or an IP literal. Empty is the zero value (unset -> caller
/// default) and passes; a non-empty garbage name (`bad/name`,
/// `bad host`, `user@host`, `host:443`, `*.example.com`) rejects
/// at validate/build time instead of at connect time
/// (TLS-SNI-FORMAT-01). `ctx` names the field, e.g.
/// `outbound 'x' (hysteria2).tls.server_name`.
pub fn check_server_name(name: &str, ctx: &str) -> Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    rustls::pki_types::ServerName::try_from(name.to_string())
        .map(|_| ())
        .map_err(|_| anyhow!("{ctx} '{name}' is not a valid server name"))
}

/// ShadowTLS `handshake_for_server_name` map key: an exact SNI
/// name or a `*.suffix` wildcard whose suffix is a valid server
/// name. Anything else can never match a ClientHello SNI.
pub fn check_sni_map_key(key: &str, ctx: &str) -> Result<()> {
    let name = key.strip_prefix("*.").unwrap_or(key);
    if name.is_empty() {
        return Err(anyhow!("{ctx} key '{key}' is not a valid server name"));
    }
    check_server_name(name, &format!("{ctx} key"))
}

/// `check_server_name` for a `tls` object's `server_name` field
/// (absent/null/empty = unset). `ctx` names the tls object.
pub fn check_tls_server_name(tls: &Value, ctx: &str) -> Result<()> {
    if let Some(name) = s_strict(tls, "server_name", ctx)? {
        check_server_name(name, &format!("{ctx}.server_name"))?;
    }
    Ok(())
}

pub fn server_addr(v: &Value) -> Result<Addr> {
    let host = s_strict(v, "server", "outbound")?.ok_or_else(|| anyhow!("missing server"))?;
    // `server` is a bare host (IP or domain): empty, bracketed or
    // whitespace/control forms would only fail at dial time as an
    // empty/garbage domain, so reject at parse time like the WG
    // endpoint and urltest URL host rules.
    if !is_valid_bare_host(host) {
        return Err(anyhow!("server '{host}' is not a valid host"));
    }
    let port =
        u16_strict(v, "server_port", "outbound")?.ok_or_else(|| anyhow!("missing server_port"))?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(Addr::Socket(SocketAddr::new(ip, port)))
    } else {
        Ok(Addr::Domain(host.to_string(), port))
    }
}
pub fn tag_of(v: &Value) -> String {
    s(v, "tag").unwrap_or("").to_string()
}
pub fn kind_of(v: &Value) -> String {
    s(v, "type").unwrap_or("").to_string()
}

/// TCP connect with a deadline (OS SYN retransmit to a black-holed
/// address otherwise pins the dial task/permit for minutes).
pub async fn connect_tcp(addr: SocketAddr) -> Result<tokio::net::TcpStream> {
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| anyhow!("tcp connect timeout: {addr}"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Dial through an outbound with an overall deadline. Individual
/// outbounds bound their own handshakes inconsistently (some not at
/// all); the caller-side bound guarantees the pending/established
/// permit and handler task are always released. Generous enough for
/// QUIC connect+auth and chained detours.
pub async fn dial_tcp_timed(ob: &OutboundRef, dest: &Addr) -> Result<BoxStream> {
    let timeout = ob
        .dial_timeout()
        .unwrap_or(std::time::Duration::from_secs(60));
    tokio::time::timeout(timeout, ob.dial_tcp(dest))
        .await
        .map_err(|_| anyhow!("dial_tcp timeout via {} to {dest}", ob.tag()))?
}

pub async fn dial_tcp_ctx_timed(
    ob: &OutboundRef,
    dest: &Addr,
    ctx: &DialContext,
) -> Result<BoxStream> {
    let timeout = ob
        .dial_timeout()
        .unwrap_or(std::time::Duration::from_secs(60));
    tokio::time::timeout(timeout, ob.dial_tcp_ctx(dest, ctx))
        .await
        .map_err(|_| anyhow!("dial_tcp timeout via {} to {dest}", ob.tag()))?
}

pub async fn dial_udp_timed(ob: &OutboundRef, dest: &Addr) -> Result<Box<dyn UdpSession>> {
    tokio::time::timeout(std::time::Duration::from_secs(30), ob.dial_udp(dest))
        .await
        .map_err(|_| anyhow!("dial_udp timeout via {} to {dest}", ob.tag()))?
}

pub async fn dial_udp_ctx_timed(
    ob: &OutboundRef,
    dest: &Addr,
    ctx: &DialContext,
) -> Result<Box<dyn UdpSession>> {
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        ob.dial_udp_ctx(dest, ctx),
    )
    .await
    .map_err(|_| anyhow!("dial_udp timeout via {} to {dest}", ob.tag()))?
}

struct TimedOutbound(OutboundRef);

#[async_trait]
impl Outbound for TimedOutbound {
    fn tag(&self) -> &str {
        self.0.tag()
    }
    fn kind(&self) -> &str {
        self.0.kind()
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        dial_tcp_timed(&self.0, dest).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        dial_tcp_ctx_timed(&self.0, dest, ctx).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        dial_udp_timed(&self.0, dest).await
    }
    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        dial_udp_ctx_timed(&self.0, dest, ctx).await
    }
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        self.0.attach_dns(dns)
    }
    fn attach_router(&self, router: std::sync::Arc<crate::route::Router>) {
        self.0.attach_router(router)
    }
    async fn start(&self) -> Result<()> {
        self.0.start().await
    }
    fn is_endpoint_server(&self) -> bool {
        self.0.is_endpoint_server()
    }
    fn group_all(&self) -> Option<Vec<String>> {
        self.0.group_all()
    }
    fn group_now(&self) -> Option<String> {
        self.0.group_now()
    }
    fn group_select(&self, tag: &str) -> Option<Result<()>> {
        self.0.group_select(tag)
    }
    fn check_summary(&self) -> Option<String> {
        self.0.check_summary()
    }
    fn dial_timeout(&self) -> Option<std::time::Duration> {
        self.0.dial_timeout()
    }
}

pub fn wrap_timed(ob: OutboundRef) -> OutboundRef {
    Arc::new(TimedOutbound(ob))
}

/// Shared constraint verifier for `#[cfg(test)]` `kind() == "direct"` outbound mocks so
/// test stubs implement `dial_tcp_ctx`/`dial_udp_ctx` without weakening the trait-level C3
/// fail-closed default or silently dropping `DirectOnly` / `TunnelOnly` / `FamilyBound` checks.
///
/// Mirrors production `Direct` fail-closed semantics for `FamilyBound`: test mocks do not
/// carry a controlled `DnsClient`, so an unresolved `Addr::Domain` under `FamilyBound` cannot
/// verify the remote IP family and MUST fail closed.
#[cfg(test)]
pub(crate) fn check_test_direct_ctx(tag: &str, dest: &Addr, ctx: &DialContext) -> Result<()> {
    ctx.constraint.check_direct(tag)?;
    match dest {
        Addr::Socket(sa) => ctx.constraint.check_ip(sa.ip())?,
        Addr::Domain(_, _) if ctx.constraint.required_family().is_some() => {
            return Err(anyhow!(
                "test direct mock '{tag}': FamilyBound domain target '{dest}' cannot enforce IP family without controlled DNS (fail-closed)"
            ));
        }
        Addr::Domain(_, _) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyUdp;
    #[async_trait]
    impl UdpSession for DummyUdp {
        async fn send(&self, _dest: &Addr, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            Err(anyhow!("dummy udp closed"))
        }
    }

    struct DefaultCtxOnlyOutbound {
        tag: &'static str,
        kind: &'static str,
    }
    #[async_trait]
    impl Outbound for DefaultCtxOnlyOutbound {
        fn tag(&self) -> &str {
            self.tag
        }
        fn kind(&self) -> &str {
            self.kind
        }
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            let (a, _b) = tokio::io::duplex(64);
            Ok(Box::pin(a))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            Ok(Box::new(DummyUdp))
        }
    }

    #[tokio::test]
    async fn default_dial_ctx_fail_closed_matrix() {
        let target = Addr::Socket("127.0.0.1:443".parse().unwrap());
        let cases = [
            ("direct", "direct"),
            ("direct", "custom"),
            ("warp-out", "warp"),
        ];
        let forbidden = [
            EgressConstraint::DirectOnly {
                tag: "direct".into(),
            },
            EgressConstraint::DirectOnly {
                tag: "other".into(),
            },
            EgressConstraint::DirectOnly { tag: String::new() },
            EgressConstraint::TunnelOnly {
                tag: "direct".into(),
            },
            EgressConstraint::TunnelOnly {
                tag: "warp-out".into(),
            },
            EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly {
                    tag: "direct".into(),
                }),
            },
            EgressConstraint::FamilyBound {
                family: IpFamily::V6,
                target: Box::new(EgressConstraint::TunnelOnly {
                    tag: "warp-out".into(),
                }),
            },
        ];

        for (tag, kind) in cases {
            let ob = DefaultCtxOnlyOutbound { tag, kind };
            // Only Unconstrained delegates to dial_tcp/dial_udp.
            assert!(
                ob.dial_tcp_ctx(&target, &DialContext::default())
                    .await
                    .is_ok(),
                "Unconstrained TCP should pass for ({tag}, {kind})"
            );
            assert!(
                ob.dial_udp_ctx(&target, &DialContext::default())
                    .await
                    .is_ok(),
                "Unconstrained UDP should pass for ({tag}, {kind})"
            );

            // Every non-Unconstrained constraint (including matching DirectOnly on kind=="direct")
            // MUST remain fail-closed in the trait default so C3/C6 boundaries can never be bypassed.
            for constraint in &forbidden {
                let ctx = DialContext {
                    constraint: constraint.clone(),
                    ..Default::default()
                };
                let err_tcp = ob
                    .dial_tcp_ctx(&target, &ctx)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("expected fail-closed TCP for ({tag}, {kind}) under {constraint:?}")
                    })
                    .to_string();
                assert!(
                    err_tcp.contains("fail-closed"),
                    "TCP error must report fail-closed for ({tag}, {kind}) under {constraint:?}: {err_tcp}"
                );
                let err_udp = ob
                    .dial_udp_ctx(&target, &ctx)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("expected fail-closed UDP for ({tag}, {kind}) under {constraint:?}")
                    })
                    .to_string();
                assert!(
                    err_udp.contains("fail-closed"),
                    "UDP error must report fail-closed for ({tag}, {kind}) under {constraint:?}: {err_udp}"
                );
            }
        }
    }

    #[test]
    fn egress_constraint_matrix_direct_tunnel_and_family() {
        let v4 = Addr::Socket("127.0.0.1:443".parse().unwrap());
        let v6 = Addr::Socket("[::1]:443".parse().unwrap());

        // Unconstrained
        let unc = DialContext::default();
        assert!(check_test_direct_ctx("d1", &v4, &unc).is_ok());
        assert!(check_test_direct_ctx("d1", &v6, &unc).is_ok());
        assert!(unc.constraint.check_tunnel("warp").is_ok());

        // DirectOnly exact tag match vs mismatch vs tunnel
        let d_only = DialContext {
            constraint: EgressConstraint::DirectOnly { tag: "d1".into() },
            ..Default::default()
        };
        assert!(check_test_direct_ctx("d1", &v4, &d_only).is_ok());
        assert!(check_test_direct_ctx("d2", &v4, &d_only).is_err());
        assert!(d_only.constraint.check_tunnel("d1").is_err());
        assert!(d_only.constraint.check_tunnel("warp").is_err());

        // TunnelOnly rejects direct, accepts exact tag and "#child" suffix
        let t_only = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "warp".into(),
            },
            ..Default::default()
        };
        assert!(check_test_direct_ctx("direct", &v4, &t_only).is_err());
        assert!(check_test_direct_ctx("warp", &v4, &t_only).is_err());
        assert!(t_only.constraint.check_tunnel("warp").is_ok());
        assert!(t_only.constraint.check_tunnel("warp#wg").is_ok());
        assert!(t_only.constraint.check_tunnel("tor").is_err());

        // FamilyBound(V4, DirectOnly("d1"))
        let fam_d = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly { tag: "d1".into() }),
            },
            ..Default::default()
        };
        assert!(check_test_direct_ctx("d1", &v4, &fam_d).is_ok());
        assert!(check_test_direct_ctx("d1", &v6, &fam_d).is_err());
        assert!(check_test_direct_ctx("d2", &v4, &fam_d).is_err());
        assert!(fam_d.constraint.check_tunnel("d1").is_err());

        // FamilyBound(V6, TunnelOnly("warp"))
        let fam_t = EgressConstraint::FamilyBound {
            family: IpFamily::V6,
            target: Box::new(EgressConstraint::TunnelOnly {
                tag: "warp".into(),
            }),
        };
        assert!(fam_t.check_tunnel("warp#wg").is_ok());
        assert!(fam_t.check_ip("::1".parse().unwrap()).is_ok());
        assert!(fam_t.check_ip("127.0.0.1".parse().unwrap()).is_err());
        assert!(fam_t.check_direct("direct").is_err());
    }

    #[test]
    fn check_test_direct_ctx_domain_and_empty_tag_semantics() {
        let v4 = Addr::Socket("127.0.0.1:443".parse().unwrap());
        let v6 = Addr::Socket("[::1]:443".parse().unwrap());
        let domain = Addr::Domain("example.com".into(), 443);

        let unc = DialContext::default();
        let d_named = DialContext {
            constraint: EgressConstraint::DirectOnly { tag: "d1".into() },
            ..Default::default()
        };
        let d_empty = DialContext {
            constraint: EgressConstraint::DirectOnly { tag: String::new() },
            ..Default::default()
        };
        let t_only = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "warp".into(),
            },
            ..Default::default()
        };
        let fam_v4_named = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly { tag: "d1".into() }),
            },
            ..Default::default()
        };
        let fam_v6_named = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V6,
                target: Box::new(EgressConstraint::DirectOnly { tag: "d1".into() }),
            },
            ..Default::default()
        };
        let fam_v4_unc = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::Unconstrained),
            },
            ..Default::default()
        };
        let fam_v4_empty = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly { tag: String::new() }),
            },
            ..Default::default()
        };

        // 1. Domain + FamilyBound MUST fail closed (cannot enforce IP family without controlled DNS).
        for (label, tag, ctx) in [
            ("FamilyBound(V4, DirectOnly(d1))", "d1", &fam_v4_named),
            ("FamilyBound(V6, DirectOnly(d1))", "d1", &fam_v6_named),
            ("FamilyBound(V4, Unconstrained)", "d1", &fam_v4_unc),
            ("FamilyBound(V4, DirectOnly(''))", "d1", &fam_v4_empty),
            ("FamilyBound(V4, DirectOnly('')) empty mock tag", "", &fam_v4_empty),
        ] {
            let err = check_test_direct_ctx(tag, &domain, ctx)
                .err()
                .unwrap_or_else(|| panic!("expected fail-closed for domain under {label}"))
                .to_string();
            assert!(
                err.contains("fail-closed"),
                "expected fail-closed error for domain under {label}, got: {err}"
            );
        }

        // 2. Domain + DirectOnly / Unconstrained / TunnelOnly
        assert!(check_test_direct_ctx("d1", &domain, &d_named).is_ok());
        assert!(check_test_direct_ctx("d2", &domain, &d_named).is_err());
        assert!(check_test_direct_ctx("d1", &domain, &unc).is_ok());
        assert!(check_test_direct_ctx("d1", &domain, &t_only).is_err());

        // 3. Empty tag positive & negative semantics:
        //    - empty mock tag "" MUST be rejected by named DirectOnly("d1"), FamilyBound(..., DirectOnly("d1")), and TunnelOnly
        assert!(check_test_direct_ctx("", &v4, &d_named).is_err());
        assert!(check_test_direct_ctx("", &domain, &d_named).is_err());
        assert!(check_test_direct_ctx("", &v4, &fam_v4_named).is_err());
        assert!(check_test_direct_ctx("", &v4, &t_only).is_err());
        //    - empty mock tag "" is allowed under Unconstrained
        assert!(check_test_direct_ctx("", &v4, &unc).is_ok());
        assert!(check_test_direct_ctx("", &domain, &unc).is_ok());
        //    - wildcard DirectOnly("") matches any direct outbound tag (named or empty),
        //      while FamilyBound still enforces IP family on Socket targets
        assert!(check_test_direct_ctx("d1", &v4, &d_empty).is_ok());
        assert!(check_test_direct_ctx("", &v4, &d_empty).is_ok());
        assert!(check_test_direct_ctx("d1", &domain, &d_empty).is_ok());
        assert!(check_test_direct_ctx("", &domain, &d_empty).is_ok());
        assert!(check_test_direct_ctx("d1", &v4, &fam_v4_empty).is_ok());
        assert!(check_test_direct_ctx("", &v4, &fam_v4_empty).is_ok());
        assert!(check_test_direct_ctx("d1", &v6, &fam_v4_empty).is_err());
        assert!(check_test_direct_ctx("", &v6, &fam_v4_empty).is_err());
    }

    #[test]
    fn parse_go_duration_signed_nanos_matches_go_semantics() {
        for (input, expected) in [
            ("0", 0),
            ("+0", 0),
            ("-0", 0),
            ("0s", 0),
            ("-0s", 0),
            ("+0s", 0),
            ("0ms", 0),
            ("5ns", 5),
            ("1us", 1_000),
            ("1µs", 1_000),
            ("1μs", 1_000),
            ("500ms", 500_000_000),
            ("-500ms", -500_000_000),
            ("5s", 5_000_000_000),
            ("+5s", 5_000_000_000),
            ("-5s", -5_000_000_000),
            ("0.5s", 500_000_000),
            (".5s", 500_000_000),
            ("5.s", 5_000_000_000),
            ("4999ms", 4_999_000_000),
            ("1m30s", 90_000_000_000),
            ("-1m30s", -90_000_000_000),
            ("1h", 3_600_000_000_000),
            ("1d", 86_400_000_000_000),
        ] {
            assert_eq!(
                parse_go_duration_signed_nanos(input).unwrap(),
                expected,
                "input={input}"
            );
        }

        for bad in [
            "",
            "-",
            "+",
            "--5s",
            "-+5s",
            "+-5s",
            "- 5s",
            " 5s ",
            "5s ",
            "5",
            "-5",
            "0.0",
            "1s-2s",
            ".",
            ".s",
            "-.s",
            "1.2.3s",
            "bogus",
            "NaN",
            "inf",
            "-inf",
            "9999999999999999999h",
        ] {
            assert!(
                parse_go_duration_signed_nanos(bad).is_err(),
                "expected error for bad duration '{bad}'"
            );
        }
    }
}
