//! sing-box compatible router: rule evaluation, CIDR matching, port ranges,
//! and local/remote source JSON rule_sets.

use crate::core::*;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream as StdTcpStream};
use std::path::Path;
use std::time::Duration;

pub struct Router {
    reg: Registry,
    final_tag: Option<String>,
    rules: Vec<Rule>,
    rule_sets: HashMap<String, Vec<RuleMatcher>>,
}

struct Rule {
    matcher: RuleMatcher,
    action: RuleAction,
}

enum RuleAction {
    Route(String),
    Reject,
    /// `sniff` / `resolve` are currently skipped because packet sniffing and
    /// route-time DNS resolution are not wired into `Router::route`.
    SkipSilent,
    /// Unknown actions are skipped with a warning.
    SkipWarn(String),
}

#[derive(Clone)]
struct RuleMatcher {
    inbound: Vec<String>,
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    ip_cidr: Vec<Cidr>,
    port: Vec<u16>,
    port_range: Vec<(u16, u16)>,
    network: Vec<String>,
    rule_set: Vec<String>,
    /// True when `process_name` or `process_path` is specified. Because this
    /// router has no OS process metadata, any rule filtering by process never
    /// matches.
    has_process_filter: bool,
    invert: bool,
}

#[derive(Clone, Copy)]
enum Cidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl Cidr {
    fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|e| anyhow!("invalid ip in cidr '{s}': {e}"))?;
            let pfx: u32 = pfx_s
                .parse()
                .map_err(|e| anyhow!("invalid prefix in cidr '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if pfx > 32 {
                        return Err(anyhow!("ipv4 cidr prefix > 32: '{s}'"));
                    }
                    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    Ok(Cidr::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if pfx > 128 {
                        return Err(anyhow!("ipv6 cidr prefix > 128: '{s}'"));
                    }
                    let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
                    Ok(Cidr::V6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|e| anyhow!("invalid cidr/ip '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(Cidr::V4 {
                    net: u32::from(v4),
                    mask: !0u32,
                }),
                IpAddr::V6(v6) => Ok(Cidr::V6 {
                    net: u128::from(v6),
                    mask: !0u128,
                }),
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Cidr::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Cidr::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

impl RuleMatcher {
    fn from_value(v: &Value) -> Result<Self> {
        let inbound = str_list(v, "inbound");
        let domain = str_list(v, "domain")
            .into_iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let domain_suffix = str_list(v, "domain_suffix")
            .into_iter()
            .map(|d| {
                d.trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|d| !d.is_empty())
            .collect();
        let domain_keyword = str_list(v, "domain_keyword")
            .into_iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();

        let mut ip_cidr = Vec::new();
        for c in str_list(v, "ip_cidr") {
            ip_cidr.push(Cidr::parse(&c)?);
        }

        let port = u16_list(v, "port")?;

        let mut port_range = Vec::new();
        for pr in str_list(v, "port_range") {
            port_range.push(parse_port_range(&pr)?);
        }

        let network = str_list(v, "network")
            .into_iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();

        let rule_set = str_list(v, "rule_set");

        let has_process_filter =
            !str_list(v, "process_name").is_empty() || !str_list(v, "process_path").is_empty();
        let invert = b(v, "invert");

        Ok(Self {
            inbound,
            domain,
            domain_suffix,
            domain_keyword,
            ip_cidr,
            port,
            port_range,
            network,
            rule_set,
            has_process_filter,
            invert,
        })
    }

    fn matches(
        &self,
        inbound_tag: &str,
        dest: &Addr,
        rule_sets: &HashMap<String, Vec<RuleMatcher>>,
    ) -> bool {
        // No process metadata is available; rules with process_name/process_path never match.
        if self.has_process_filter {
            return false;
        }

        let mut matched = true;

        if !self.inbound.is_empty() && !self.inbound.iter().any(|x| x == inbound_tag) {
            matched = false;
        }

        if matched && (!self.domain.is_empty() || !self.domain_suffix.is_empty() || !self.domain_keyword.is_empty()) {
            match dest {
                Addr::Domain(host, _) => {
                    let h = host.trim_end_matches('.').to_ascii_lowercase();
                    if !self.domain.is_empty() && !self.domain.iter().any(|d| d == &h) {
                        matched = false;
                    }
                    if matched
                        && !self.domain_suffix.is_empty()
                        && !self.domain_suffix.iter().any(|suf| {
                            h == *suf
                                || (h.len() > suf.len()
                                    && h.ends_with(suf.as_str())
                                    && h.as_bytes()[h.len() - suf.len() - 1] == b'.')
                        })
                    {
                        matched = false;
                    }
                    if matched
                        && !self.domain_keyword.is_empty()
                        && !self.domain_keyword.iter().any(|kw| h.contains(kw.as_str()))
                    {
                        matched = false;
                    }
                }
                Addr::Socket(_) => {
                    matched = false;
                }
            }
        }

        if matched && !self.ip_cidr.is_empty() {
            match dest {
                Addr::Socket(sa) => {
                    if !self.ip_cidr.iter().any(|c| c.contains(sa.ip())) {
                        matched = false;
                    }
                }
                Addr::Domain(_, _) => {
                    matched = false;
                }
            }
        }

        let p = dest.port();
        if matched && !self.port.is_empty() && !self.port.contains(&p) {
            matched = false;
        }

        if matched
            && !self.port_range.is_empty()
            && !self.port_range.iter().any(|&(lo, hi)| p >= lo && p <= hi)
        {
            matched = false;
        }

        if matched && !self.network.is_empty() {
            // Router::route() has no network parameter, so TCP is assumed:
            // "tcp" matches and "udp" does not.
            if !self.network.iter().any(|n| n == "tcp") {
                matched = false;
            }
        }

        if matched && !self.rule_set.is_empty() {
            let rs_hit = self.rule_set.iter().any(|rs_tag| {
                rule_sets
                    .get(rs_tag)
                    .map(|list| list.iter().any(|m| m.matches(inbound_tag, dest, rule_sets)))
                    .unwrap_or(false)
            });
            if !rs_hit {
                matched = false;
            }
        }

        if self.invert {
            !matched
        } else {
            matched
        }
    }
}

impl Router {
    pub fn new(cfg: &Value, reg: Registry) -> Result<Self> {
        let Some(route_cfg) = cfg.get("route") else {
            return Ok(Self {
                reg,
                final_tag: None,
                rules: Vec::new(),
                rule_sets: HashMap::new(),
            });
        };

        let final_tag = s(route_cfg, "final")
            .filter(|t| !t.is_empty())
            .map(str::to_string);

        // Load rule_sets first so rules can validate references.
        let mut rule_sets: HashMap<String, Vec<RuleMatcher>> = HashMap::new();
        for rs in arr(route_cfg, "rule_set") {
            let tag = s(rs, "tag")
                .filter(|t| !t.is_empty())
                .ok_or_else(|| anyhow!("rule_set missing tag"))?;
            let rs_type = s(rs, "type").ok_or_else(|| anyhow!("rule_set '{tag}': missing type"))?;
            let matchers = load_rule_set(tag, rs_type, rs)?;
            rule_sets.insert(tag.to_string(), matchers);
        }

        let mut rules = Vec::new();
        for r in arr(route_cfg, "rules") {
            let matcher = RuleMatcher::from_value(r)?;
            for rs_tag in &matcher.rule_set {
                if !rule_sets.contains_key(rs_tag) {
                    return Err(anyhow!(
                        "route rule references undefined rule_set '{rs_tag}'"
                    ));
                }
            }
            let action_str = s(r, "action").unwrap_or("route");
            let action = match action_str {
                "route" => {
                    let ob_tag = s(r, "outbound")
                        .filter(|t| !t.is_empty())
                        .ok_or_else(|| anyhow!("route rule with action=route missing outbound"))?;
                    RuleAction::Route(ob_tag.to_string())
                }
                "reject" => RuleAction::Reject,
                "sniff" | "resolve" => {
                    // Sniffing and route-time DNS resolution are not implemented; skip rule.
                    RuleAction::SkipSilent
                }
                other => {
                    // Unknown actions are skipped with a warning at evaluation time.
                    RuleAction::SkipWarn(other.to_string())
                }
            };
            rules.push(Rule { matcher, action });
        }

        Ok(Self {
            reg,
            final_tag,
            rules,
            rule_sets,
        })
    }

    pub async fn route(&self, inbound: &str, dest: &Addr) -> Result<OutboundRef> {
        for rule in &self.rules {
            if !rule.matcher.matches(inbound, dest, &self.rule_sets) {
                continue;
            }
            match &rule.action {
                RuleAction::Route(ob_tag) => {
                    return self.reg.get(ob_tag);
                }
                RuleAction::Reject => {
                    return Err(anyhow!("route reject: inbound={inbound} dest={dest}"));
                }
                RuleAction::SkipSilent => {
                    continue;
                }
                RuleAction::SkipWarn(act) => {
                    tracing::warn!(action = %act, "unsupported route rule action, skipping");
                    continue;
                }
            }
        }

        if let Some(tag) = &self.final_tag {
            self.reg.get(tag)
        } else {
            self.reg.first()
        }
    }
}

// ============================================================================
// Rule-set loading
// ============================================================================

fn infer_format(v: &Value, loc: &str) -> String {
    if let Some(f) = s(v, "format") {
        return f.to_ascii_lowercase();
    }
    if loc.to_ascii_lowercase().ends_with(".srs") {
        "binary".to_string()
    } else {
        "source".to_string()
    }
}

fn load_rule_set(tag: &str, rs_type: &str, v: &Value) -> Result<Vec<RuleMatcher>> {
    match rs_type {
        "local" => {
            let path = s(v, "path").ok_or_else(|| anyhow!("rule_set '{tag}': missing path"))?;
            let fmt = infer_format(v, path);
            match fmt.as_str() {
                "binary" => {
                    if !Path::new(path).exists() {
                        return Err(anyhow!("rule_set '{tag}': file does not exist: {path}"));
                    }
                    Err(anyhow!(
                        "rule_set '{tag}': binary .srs format is not implemented; please use source JSON format"
                    ))
                }
                "source" => {
                    let text = std::fs::read_to_string(path)
                        .map_err(|e| anyhow!("rule_set '{tag}': read '{path}' failed: {e}"))?;
                    parse_source_rule_set(tag, &text)
                }
                other => Err(anyhow!("rule_set '{tag}': unsupported format '{other}'")),
            }
        }
        "remote" => {
            let url = s(v, "url").ok_or_else(|| anyhow!("rule_set '{tag}': missing url"))?;
            let fmt = infer_format(v, url);
            if fmt == "binary" {
                return Err(anyhow!(
                    "rule_set '{tag}': remote binary .srs format is not implemented; please use source JSON format"
                ));
            }
            if fmt != "source" {
                return Err(anyhow!("rule_set '{tag}': unsupported format '{fmt}'"));
            }
            if url.starts_with("https://") {
                return Err(anyhow!(
                    "rule_set '{tag}': remote https:// rule_set is not implemented (only http:// is supported in synchronous Router::new)"
                ));
            }
            let body = http_get_blocking(url)
                .map_err(|e| anyhow!("rule_set '{tag}': failed to fetch '{url}': {e}"))?;
            parse_source_rule_set(tag, &body)
        }
        other => Err(anyhow!("rule_set '{tag}': unsupported type '{other}'")),
    }
}

fn parse_source_rule_set(tag: &str, text: &str) -> Result<Vec<RuleMatcher>> {
    let val: Value = serde_json::from_str(text)
        .map_err(|e| anyhow!("rule_set '{tag}': invalid JSON: {e}"))?;
    let mut matchers = Vec::new();
    for r in arr(&val, "rules") {
        matchers.push(RuleMatcher::from_value(r)?);
    }
    Ok(matchers)
}

fn http_get_blocking(url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("only http:// URLs are supported: {url}"))?;
    let split = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..split];
    let path = if split < rest.len() {
        &rest[split..]
    } else {
        "/"
    };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 host in url: {url}"))?;
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            80
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p.parse::<u16>()?)
    } else {
        (authority, 80)
    };

    let mut stream = StdTcpStream::connect((host, port))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response"))?;
    let hdr_str = std::str::from_utf8(&raw[..sep])?;
    let status_line = hdr_str.split("\r\n").next().unwrap_or("");
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(anyhow!("HTTP GET failed: {status_line}"));
    }
    let is_chunked = hdr_str.lines().any(|l| {
        l.split_once(':')
            .map(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
            .unwrap_or(false)
    });
    let body_bytes = if is_chunked {
        decode_chunked(&raw[sep + 4..])?
    } else {
        raw[sep + 4..].to_vec()
    };
    Ok(String::from_utf8(body_bytes)?)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(anyhow!("truncated chunked encoding"));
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
            return Err(anyhow!("truncated chunk body"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

// ============================================================================
// Parsing helpers
// ============================================================================

fn str_list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::String(x)) => vec![x.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn u16_list(v: &Value, k: &str) -> Result<Vec<u16>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Number(n)) => {
            let p = n
                .as_u64()
                .ok_or_else(|| anyhow!("invalid port number: {n}"))?;
            Ok(vec![u16::try_from(p)?])
        }
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for x in a {
                let p = x
                    .as_u64()
                    .ok_or_else(|| anyhow!("invalid port number in array: {x}"))?;
                out.push(u16::try_from(p)?);
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!("invalid port field '{k}': {other}")),
    }
}

fn parse_port_range(s: &str) -> Result<(u16, u16)> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid port_range '{s}' (expected a:b)"))?;
    let lo = if a.is_empty() { 0 } else { a.parse::<u16>()? };
    let hi = if b.is_empty() { 65535 } else { b.parse::<u16>()? };
    if lo > hi {
        return Err(anyhow!("invalid port_range '{s}': start > end"));
    }
    Ok((lo, hi))
}

// Silence unused import warning if Ipv4Addr/Ipv6Addr are only referenced in tests.
const _: fn() -> (Ipv4Addr, Ipv6Addr) = || (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_basic;
    use serde_json::json;
    use std::net::SocketAddr;

    fn make_reg() -> Registry {
        let mut reg = Registry::default();
        for (kind, tag) in [("direct", "direct"), ("block", "block")] {
            let ob = outbound_basic::build(&json!({"type": kind, "tag": tag}), &reg)
                .unwrap()
                .unwrap();
            reg.order.push(tag.into());
            reg.outbounds.insert(tag.into(), ob);
        }
        reg
    }

    #[tokio::test]
    async fn test_route_rules_and_final() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "final": "direct",
                "rules": [
                    { "domain_suffix": "ads.example.com", "action": "reject" },
                    { "inbound": "special-in", "port": 443, "outbound": "block" },
                    { "ip_cidr": ["10.0.0.0/8", "fc00::/7"], "outbound": "block" },
                    { "port_range": "8000:8100", "outbound": "block" },
                    { "process_name": "curl", "outbound": "block" },
                    { "action": "sniff" }
                ]
            }
        });

        let router = Router::new(&cfg, reg).unwrap();

        // domain_suffix -> reject
        let res = router
            .route("socks-in", &Addr::Domain("sub.ads.example.com".into(), 443))
            .await;
        assert!(res.is_err());
        assert!(res.err().unwrap().to_string().contains("reject"));

        // inbound + port -> block
        let ob = router
            .route("special-in", &Addr::Domain("ok.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        // ip_cidr v4 -> block
        let ob = router
            .route(
                "socks-in",
                &Addr::Socket("10.1.2.3:80".parse::<SocketAddr>().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        // ip_cidr v6 -> block
        let ob = router
            .route(
                "socks-in",
                &Addr::Socket("[fd12::1]:80".parse::<SocketAddr>().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        // port_range -> block
        let ob = router
            .route("socks-in", &Addr::Domain("any.org".into(), 8080))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        // Unmatched (process_name does not match, sniff is skipped) -> final (direct)
        let ob = router
            .route("socks-in", &Addr::Domain("example.org".into(), 80))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "direct");
    }

    #[test]
    fn test_undefined_rule_set_errors() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "rules": [
                    { "rule_set": "missing-rs", "outbound": "direct" }
                ]
            }
        });
        assert!(Router::new(&cfg, reg).is_err());
    }
}
