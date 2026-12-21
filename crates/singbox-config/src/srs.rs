//! Clean-room `.srs` binary rule-set decoder, Concord translator, and test fixture encoder.
//!
//! Implemented strictly from public `.srs` wire format documentation (`SPEC.md` §5.8.2):
//! - 3-byte magic `"SRS"`, 1-byte version (`1..=4`), RFC 1950 zlib stream body
//! - LEB128 uvarint framing, default (`0x00`) and logical (`0x01`) rules
//! - Succinct bitvector trie (`0x02`) for reversed exact domains & suffix patterns
//! - Binary IPSet (`0x05`, `0x06`) inclusive address ranges losslessly split into aligned CIDRs

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::cursor::parse_singbox_port_range;
use crate::diag::ErrorCode;

pub const SRS_MAGIC: [u8; 3] = *b"SRS";
pub const MAX_SRS_COMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SRS_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const MAX_RECURSION_DEPTH: usize = 32;
const MAX_TRIE_NODES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SrsError {
    Invalid(String),
    UnsupportedValue(String),
    EngineUnsupported(String),
}

impl SrsError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            SrsError::Invalid(_) => ErrorCode::InvalidValue,
            SrsError::UnsupportedValue(_) => ErrorCode::UnsupportedValue,
            SrsError::EngineUnsupported(_) => ErrorCode::EngineUnsupported,
        }
    }
}

impl std::fmt::Display for SrsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SrsError::Invalid(m)
            | SrsError::UnsupportedValue(m)
            | SrsError::EngineUnsupported(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for SrsError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogicalMode {
    And,
    Or,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SrsDefaultRule {
    pub network: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    pub source_ip_cidr: Vec<String>,
    pub ip_cidr: Vec<String>,
    pub source_port: Vec<u16>,
    pub source_port_range: Vec<String>,
    pub port: Vec<u16>,
    pub port_range: Vec<String>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub invert: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrsLogicalRule {
    pub mode: LogicalMode,
    pub rules: Vec<SrsRule>,
    pub invert: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SrsRule {
    Default(SrsDefaultRule),
    Logical(SrsLogicalRule),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrsRuleSet {
    pub version: u8,
    pub rules: Vec<SrsRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcordProviderBehavior {
    Domain,
    IpCidr,
    Classical,
}

impl ConcordProviderBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            ConcordProviderBehavior::Domain => "domain",
            ConcordProviderBehavior::IpCidr => "ipcidr",
            ConcordProviderBehavior::Classical => "classical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcordRuleProviderPayload {
    pub behavior: ConcordProviderBehavior,
    pub payload: Vec<String>,
}

/// Decodes an `.srs` binary rule-set from raw bytes.
pub fn parse_srs(bytes: &[u8]) -> Result<SrsRuleSet, SrsError> {
    if bytes.len() > MAX_SRS_COMPRESSED_BYTES {
        return Err(SrsError::Invalid(format!(
            ".srs file exceeds maximum allowed size of {} bytes",
            MAX_SRS_COMPRESSED_BYTES
        )));
    }
    if bytes.len() < 4 {
        return Err(SrsError::Invalid(
            ".srs data too short for 4-byte header".to_owned(),
        ));
    }
    if bytes[0..3] != SRS_MAGIC {
        return Err(SrsError::Invalid(
            "invalid .srs magic header (expected \"SRS\")".to_owned(),
        ));
    }
    let version = bytes[3];
    if !(1..=4).contains(&version) {
        return Err(SrsError::UnsupportedValue(format!(
            "unsupported .srs version {version}; supported versions: 1..=4"
        )));
    }

    let decoder = ZlibDecoder::new(&bytes[4..]);
    let mut inflated = Vec::new();
    let mut bounded = decoder.take((MAX_SRS_DECOMPRESSED_BYTES as u64) + 1);
    bounded
        .read_to_end(&mut inflated)
        .map_err(|err| SrsError::Invalid(format!("failed to decompress .srs zlib body: {err}")))?;
    if inflated.len() > MAX_SRS_DECOMPRESSED_BYTES {
        return Err(SrsError::Invalid(format!(
            ".srs decompressed body exceeds maximum allowed size of {} bytes",
            MAX_SRS_DECOMPRESSED_BYTES
        )));
    }

    let mut reader = ByteReader::new(&inflated);
    let rule_count = reader.read_uvarint()?;
    let rule_count_usize = usize::try_from(rule_count)
        .map_err(|_| SrsError::Invalid("rule_count overflows platform usize".to_owned()))?;
    if rule_count_usize > 1_000_000 {
        return Err(SrsError::Invalid(format!(
            "unreasonable .srs rule_count {rule_count_usize}"
        )));
    }

    let mut rules = Vec::with_capacity(rule_count_usize.min(1024));
    for _ in 0..rule_count_usize {
        rules.push(read_rule(&mut reader, 0)?);
    }

    Ok(SrsRuleSet { version, rules })
}

struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, SrsError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(SrsError::Invalid(
                "unexpected EOF in .srs stream".to_owned(),
            ));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SrsError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| SrsError::Invalid("length overflow in .srs stream".to_owned()))?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(SrsError::Invalid(format!(
                "unexpected EOF in .srs stream (needed {len} bytes)"
            )));
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_u16_be(&mut self) -> Result<u16, SrsError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, SrsError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_uvarint(&mut self) -> Result<u64, SrsError> {
        let mut out: u64 = 0;
        let mut shift: u32 = 0;
        for i in 0..10 {
            let b = self.read_u8()?;
            if i == 9 && b > 1 {
                return Err(SrsError::Invalid(
                    "uvarint overflow in .srs stream".to_owned(),
                ));
            }
            out |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(SrsError::Invalid("uvarint exceeds 10 bytes".to_owned()))
    }

    fn read_string(&mut self) -> Result<String, SrsError> {
        let len = usize::try_from(self.read_uvarint()?)
            .map_err(|_| SrsError::Invalid("string length overflow".to_owned()))?;
        let raw = self.read_exact(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|err| SrsError::Invalid(format!("invalid UTF-8 string in .srs: {err}")))
    }

    fn read_string_list(&mut self) -> Result<Vec<String>, SrsError> {
        let count = usize::try_from(self.read_uvarint()?)
            .map_err(|_| SrsError::Invalid("string list count overflow".to_owned()))?;
        if count > self.buf.len().saturating_sub(self.pos) {
            return Err(SrsError::Invalid(
                "string list count exceeds remaining .srs stream".to_owned(),
            ));
        }
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn read_u16_list(&mut self) -> Result<Vec<u16>, SrsError> {
        let count = usize::try_from(self.read_uvarint()?)
            .map_err(|_| SrsError::Invalid("u16 list count overflow".to_owned()))?;
        if count.saturating_mul(2) > self.buf.len().saturating_sub(self.pos) {
            return Err(SrsError::Invalid(
                "u16 list count exceeds remaining .srs stream".to_owned(),
            ));
        }
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.read_u16_be()?);
        }
        Ok(out)
    }

    fn read_bool_byte(&mut self) -> Result<bool, SrsError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(SrsError::Invalid(format!(
                "invalid boolean byte 0x{other:02x} in .srs stream"
            ))),
        }
    }
}

fn read_rule(r: &mut ByteReader<'_>, depth: usize) -> Result<SrsRule, SrsError> {
    if depth > MAX_RECURSION_DEPTH {
        return Err(SrsError::Invalid(
            ".srs logical rule nesting exceeds maximum depth".to_owned(),
        ));
    }
    match r.read_u8()? {
        0x00 => read_default_rule(r),
        0x01 => read_logical_rule(r, depth),
        other => Err(SrsError::Invalid(format!(
            "unknown .srs rule_type 0x{other:02x}"
        ))),
    }
}

fn read_logical_rule(r: &mut ByteReader<'_>, depth: usize) -> Result<SrsRule, SrsError> {
    let mode = match r.read_u8()? {
        0x00 => LogicalMode::And,
        0x01 => LogicalMode::Or,
        other => {
            return Err(SrsError::Invalid(format!(
                "invalid .srs logical mode 0x{other:02x}"
            )));
        }
    };
    let count = usize::try_from(r.read_uvarint()?)
        .map_err(|_| SrsError::Invalid("logical sub-rule count overflow".to_owned()))?;
    if count > 100_000 {
        return Err(SrsError::Invalid(format!(
            "unreasonable .srs logical sub-rule count {count}"
        )));
    }
    let mut rules = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        rules.push(read_rule(r, depth + 1)?);
    }
    let invert = r.read_bool_byte()?;
    Ok(SrsRule::Logical(SrsLogicalRule {
        mode,
        rules,
        invert,
    }))
}

fn read_default_rule(r: &mut ByteReader<'_>) -> Result<SrsRule, SrsError> {
    let mut rule = SrsDefaultRule::default();
    loop {
        let tag = r.read_u8()?;
        match tag {
            0xFF => {
                rule.invert = r.read_bool_byte()?;
                return Ok(SrsRule::Default(rule));
            }
            0x00 => {
                let _ = r.read_u16_list()?;
                return Err(SrsError::EngineUnsupported(
                    ".srs item query_type (0x00) is not supported in Concord rule providers"
                        .to_owned(),
                ));
            }
            0x01 => {
                let nets = r.read_string_list()?;
                for n in &nets {
                    if !matches!(n.to_ascii_lowercase().as_str(), "tcp" | "udp") {
                        return Err(SrsError::Invalid(format!(
                            "invalid network \"{n}\" in .srs item 0x01"
                        )));
                    }
                }
                rule.network.extend(nets);
            }
            0x02 => {
                let (domains, suffixes) = read_domain_trie(r)?;
                rule.domain.extend(domains);
                rule.domain_suffix.extend(suffixes);
            }
            0x03 => rule.domain_keyword.extend(r.read_string_list()?),
            0x04 => rule.domain_regex.extend(r.read_string_list()?),
            0x05 => rule.source_ip_cidr.extend(read_ipset(r)?),
            0x06 => rule.ip_cidr.extend(read_ipset(r)?),
            0x07 => rule.source_port.extend(r.read_u16_list()?),
            0x08 => {
                let ranges = r.read_string_list()?;
                for rng in &ranges {
                    parse_singbox_port_range(rng).map_err(SrsError::Invalid)?;
                }
                rule.source_port_range.extend(ranges);
            }
            0x09 => rule.port.extend(r.read_u16_list()?),
            0x0A => {
                let ranges = r.read_string_list()?;
                for rng in &ranges {
                    parse_singbox_port_range(rng).map_err(SrsError::Invalid)?;
                }
                rule.port_range.extend(ranges);
            }
            0x0B => rule.process_name.extend(r.read_string_list()?),
            0x0C => rule.process_path.extend(r.read_string_list()?),
            0x0D => rule.process_path_regex.extend(r.read_string_list()?),
            0x0E => {
                return Err(SrsError::EngineUnsupported(
                    ".srs item package_name (0x0E) is not supported by Concord".to_owned(),
                ));
            }
            0x0F => {
                return Err(SrsError::EngineUnsupported(
                    ".srs item wifi_ssid (0x0F) is not supported by Concord".to_owned(),
                ));
            }
            0x10 => {
                return Err(SrsError::EngineUnsupported(
                    ".srs item wifi_bssid (0x10) is not supported by Concord".to_owned(),
                ));
            }
            0x11 => {
                return Err(SrsError::EngineUnsupported(
                    ".srs item adguard_domain (0x11) is not supported by Concord".to_owned(),
                ));
            }
            0x12..=0x17 => {
                return Err(SrsError::EngineUnsupported(format!(
                    ".srs v3/v4 network/interface item (0x{tag:02x}) is not supported by Concord"
                )));
            }
            other => {
                return Err(SrsError::Invalid(format!(
                    "unknown .srs default rule item tag 0x{other:02x}"
                )));
            }
        }
    }
}

fn read_u64_words(r: &mut ByteReader<'_>) -> Result<Vec<u64>, SrsError> {
    let count = usize::try_from(r.read_uvarint()?)
        .map_err(|_| SrsError::Invalid("bitmap word count overflow".to_owned()))?;
    if count.saturating_mul(8) > r.buf.len().saturating_sub(r.pos) {
        return Err(SrsError::Invalid(
            "bitmap word count exceeds remaining .srs stream".to_owned(),
        ));
    }
    let mut words = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        words.push(r.read_u64_be()?);
    }
    Ok(words)
}

#[inline]
fn get_bit(words: &[u64], index: usize) -> bool {
    let word = index >> 6;
    let bit = index & 63;
    words.get(word).is_some_and(|w| ((w >> bit) & 1) != 0)
}

#[inline]
fn set_bit(words: &mut Vec<u64>, index: usize) {
    let word = index >> 6;
    let bit = index & 63;
    if word >= words.len() {
        words.resize(word + 1, 0);
    }
    words[word] |= 1u64 << bit;
}

/// Decodes the succinct bitvector domain trie (item `0x02`).
///
/// Format (`SPEC.md` §5.8.2 #4):
/// - `version: u8` (`1`)
/// - `leaves`: uvarint word count + big-endian u64 words (bit `node_id` = 1 if terminal)
/// - `label_bitmaps`: uvarint word count + big-endian u64 words (`0` per edge, `1` terminates node)
/// - `labels`: uvarint byte length + raw bytes (edge label per `0` bit in `label_bitmaps`)
fn read_domain_trie(r: &mut ByteReader<'_>) -> Result<(Vec<String>, Vec<String>), SrsError> {
    let version = r.read_u8()?;
    if version != 1 {
        return Err(SrsError::UnsupportedValue(format!(
            "unsupported .srs domain trie version {version}; expected 1"
        )));
    }
    let leaves = read_u64_words(r)?;
    let label_bitmaps = read_u64_words(r)?;
    let label_len = usize::try_from(r.read_uvarint()?)
        .map_err(|_| SrsError::Invalid("domain trie labels length overflow".to_owned()))?;
    let labels = r.read_exact(label_len)?;

    let num_nodes = label_len + 1;
    if num_nodes > MAX_TRIE_NODES {
        return Err(SrsError::Invalid(format!(
            "domain trie exceeds maximum node count ({num_nodes})"
        )));
    }

    // Build adjacency ranges for each node_id in 0..num_nodes by scanning label_bitmaps once.
    let total_bits = label_bitmaps.len().saturating_mul(64);
    let mut node_edge_ranges: Vec<(usize, usize)> = Vec::with_capacity(num_nodes);
    let mut bit_pos = 0usize;
    let mut edge_cursor = 0usize;

    for node_id in 0..num_nodes {
        let edge_start = edge_cursor;
        let mut found_term = false;
        while bit_pos < total_bits {
            let is_term = get_bit(&label_bitmaps, bit_pos);
            bit_pos += 1;
            if is_term {
                found_term = true;
                break;
            }
            if edge_cursor >= label_len {
                return Err(SrsError::Invalid(
                    "domain trie label_bitmaps has more edges than labels".to_owned(),
                ));
            }
            edge_cursor += 1;
        }
        if !found_term {
            // Trailing zero-padded bitmap for leaf nodes with no explicit terminator beyond words
            if node_id < num_nodes && edge_cursor < label_len {
                return Err(SrsError::Invalid(
                    "domain trie label_bitmaps truncated before all nodes terminated".to_owned(),
                ));
            }
        }
        node_edge_ranges.push((edge_start, edge_cursor));
    }

    if edge_cursor != label_len {
        return Err(SrsError::Invalid(format!(
            "domain trie label count mismatch: consumed {edge_cursor} edges, labels has {label_len}"
        )));
    }

    // Iterative DFS from root (node 0) reconstructing all reversed keys
    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    let mut stack: Vec<(usize, usize)> = Vec::new(); // (node_id, next_edge_idx)
    let mut path_bytes: Vec<u8> = Vec::new();

    if get_bit(&leaves, 0) {
        // Empty root key is meaningless; ignore safely
    }
    let (root_start, _) = node_edge_ranges[0];
    stack.push((0, root_start));

    while let Some((node_id, next_edge)) = stack.last_mut() {
        let (_, end_edge) = node_edge_ranges[*node_id];
        if *next_edge < end_edge {
            let e = *next_edge;
            *next_edge += 1;
            let ch = labels[e];
            let child = e + 1;
            path_bytes.push(ch);

            if get_bit(&leaves, child) {
                emit_reversed_domain(&path_bytes, &mut domains, &mut suffixes)?;
            }
            let (c_start, _) = node_edge_ranges[child];
            stack.push((child, c_start));
        } else {
            stack.pop();
            if !stack.is_empty() {
                path_bytes.pop();
            }
        }
    }

    Ok((domains, suffixes))
}

fn emit_reversed_domain(
    reversed: &[u8],
    domains: &mut Vec<String>,
    suffixes: &mut Vec<String>,
) -> Result<(), SrsError> {
    if reversed.is_empty() {
        return Ok(());
    }
    let is_suffix = matches!(reversed.last(), Some(0x00 | b'.'));
    let trimmed = if is_suffix {
        let mut s = reversed;
        while matches!(s.last(), Some(0x00 | b'.')) {
            s = &s[..s.len() - 1];
        }
        s
    } else {
        reversed
    };
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut forward = trimmed.to_vec();
    forward.reverse();
    let text = String::from_utf8(forward)
        .map_err(|err| SrsError::Invalid(format!("invalid UTF-8 domain in .srs trie: {err}")))?;
    if is_suffix {
        let cleaned = text.trim_start_matches('.');
        if !cleaned.is_empty() {
            suffixes.push(cleaned.to_owned());
        }
    } else {
        domains.push(text);
    }
    Ok(())
}

/// Decodes binary IPSet (items `0x05`, `0x06`) into minimal aligned CIDR strings.
fn read_ipset(r: &mut ByteReader<'_>) -> Result<Vec<String>, SrsError> {
    let version = r.read_u8()?;
    if version != 1 {
        return Err(SrsError::UnsupportedValue(format!(
            "unsupported .srs IPSet version {version}; expected 1"
        )));
    }
    let range_count = usize::try_from(r.read_u64_be()?)
        .map_err(|_| SrsError::Invalid("IPSet range_count overflow".to_owned()))?;
    if range_count > 10_000_000 {
        return Err(SrsError::Invalid(format!(
            "unreasonable .srs IPSet range_count {range_count}"
        )));
    }

    let mut cidrs = Vec::with_capacity(range_count.min(4096));
    for _ in 0..range_count {
        let from = read_ip_bytes(r)?;
        let to = read_ip_bytes(r)?;
        match (from, to) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let start = u32::from(a);
                let end = u32::from(b);
                if start > end {
                    return Err(SrsError::Invalid(format!(
                        "invalid IPv4 range {a}..={b} in .srs IPSet"
                    )));
                }
                split_ipv4_range(start, end, &mut cidrs);
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let start = u128::from(a);
                let end = u128::from(b);
                if start > end {
                    return Err(SrsError::Invalid(format!(
                        "invalid IPv6 range {a}..={b} in .srs IPSet"
                    )));
                }
                split_ipv6_range(start, end, &mut cidrs);
            }
            _ => {
                return Err(SrsError::Invalid(
                    "mismatched IPv4/IPv6 endpoints in .srs IPSet range".to_owned(),
                ));
            }
        }
    }
    Ok(cidrs)
}

fn read_ip_bytes(r: &mut ByteReader<'_>) -> Result<IpAddr, SrsError> {
    let len = usize::try_from(r.read_uvarint()?)
        .map_err(|_| SrsError::Invalid("IP address length overflow".to_owned()))?;
    match len {
        4 => {
            let b = r.read_exact(4)?;
            Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        }
        16 => {
            let b = r.read_exact(16)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            Ok(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        other => Err(SrsError::Invalid(format!(
            "invalid IP byte length {other} in .srs IPSet (expected 4 or 16)"
        ))),
    }
}

pub fn split_ipv4_range(mut start: u32, end: u32, out: &mut Vec<String>) {
    if start == 0 && end == u32::MAX {
        out.push("0.0.0.0/0".to_owned());
        return;
    }
    while start <= end {
        let align_bits = start.trailing_zeros(); // 0..=32
        let remaining = end - start;
        let span_bits = if remaining == u32::MAX {
            32
        } else {
            (remaining + 1).ilog2()
        };
        let host_bits = align_bits.min(span_bits);
        let prefix = 32 - host_bits;
        out.push(format!("{}/{prefix}", Ipv4Addr::from(start)));
        let step = 1u32.checked_shl(host_bits);
        match step.and_then(|s| start.checked_add(s)) {
            Some(next) => start = next,
            None => break,
        }
    }
}

pub fn split_ipv6_range(mut start: u128, end: u128, out: &mut Vec<String>) {
    if start == 0 && end == u128::MAX {
        out.push("::/0".to_owned());
        return;
    }
    while start <= end {
        let align_bits = start.trailing_zeros(); // 0..=128
        let remaining = end - start;
        let span_bits = if remaining == u128::MAX {
            128
        } else {
            (remaining + 1).ilog2()
        };
        let host_bits = align_bits.min(span_bits);
        let prefix = 128 - host_bits;
        out.push(format!("{}/{prefix}", Ipv6Addr::from(start)));
        let step = 1u128.checked_shl(host_bits);
        match step.and_then(|s| start.checked_add(s)) {
            Some(next) => start = next,
            None => break,
        }
    }
}

/// Translates a decoded `SrsRuleSet` into the optimal Concord rule-provider behavior and payload.
pub fn srs_to_concord_provider(set: &SrsRuleSet) -> ConcordRuleProviderPayload {
    if is_pure_domain_set(&set.rules) {
        let mut payload = Vec::new();
        for rule in &set.rules {
            if let SrsRule::Default(d) = rule {
                for dom in &d.domain {
                    if !dom.is_empty() {
                        payload.push(dom.clone());
                    }
                }
                for suf in &d.domain_suffix {
                    let s = suf.trim_start_matches('.');
                    if !s.is_empty() {
                        payload.push(format!("+.{s}"));
                    }
                }
            }
        }
        return ConcordRuleProviderPayload {
            behavior: ConcordProviderBehavior::Domain,
            payload,
        };
    }

    if is_pure_ipcidr_set(&set.rules) {
        let mut payload = Vec::new();
        for rule in &set.rules {
            if let SrsRule::Default(d) = rule {
                for cidr in &d.ip_cidr {
                    if !cidr.is_empty() {
                        payload.push(cidr.clone());
                    }
                }
            }
        }
        return ConcordRuleProviderPayload {
            behavior: ConcordProviderBehavior::IpCidr,
            payload,
        };
    }

    ConcordRuleProviderPayload {
        behavior: ConcordProviderBehavior::Classical,
        payload: srs_to_classical_lines(&set.rules),
    }
}

/// Translates any decoded `.srs` rules into Concord `classical` rule-provider lines (no target).
pub fn srs_to_classical_lines(rules: &[SrsRule]) -> Vec<String> {
    let mut out = Vec::new();
    for rule in rules {
        emit_classical_rule(rule, &mut out);
    }
    out
}

fn is_pure_domain_set(rules: &[SrsRule]) -> bool {
    !rules.is_empty()
        && rules.iter().all(|r| match r {
            SrsRule::Default(d) => {
                !d.invert
                    && (!d.domain.is_empty() || !d.domain_suffix.is_empty())
                    && d.network.is_empty()
                    && d.domain_keyword.is_empty()
                    && d.domain_regex.is_empty()
                    && d.source_ip_cidr.is_empty()
                    && d.ip_cidr.is_empty()
                    && d.source_port.is_empty()
                    && d.source_port_range.is_empty()
                    && d.port.is_empty()
                    && d.port_range.is_empty()
                    && d.process_name.is_empty()
                    && d.process_path.is_empty()
                    && d.process_path_regex.is_empty()
            }
            SrsRule::Logical(_) => false,
        })
}

fn is_pure_ipcidr_set(rules: &[SrsRule]) -> bool {
    !rules.is_empty()
        && rules.iter().all(|r| match r {
            SrsRule::Default(d) => {
                !d.invert
                    && !d.ip_cidr.is_empty()
                    && d.network.is_empty()
                    && d.domain.is_empty()
                    && d.domain_suffix.is_empty()
                    && d.domain_keyword.is_empty()
                    && d.domain_regex.is_empty()
                    && d.source_ip_cidr.is_empty()
                    && d.source_port.is_empty()
                    && d.source_port_range.is_empty()
                    && d.port.is_empty()
                    && d.port_range.is_empty()
                    && d.process_name.is_empty()
                    && d.process_path.is_empty()
                    && d.process_path_regex.is_empty()
            }
            SrsRule::Logical(_) => false,
        })
}

fn emit_classical_rule(rule: &SrsRule, out: &mut Vec<String>) {
    match rule {
        SrsRule::Default(d) => {
            let fields = default_rule_field_groups(d);
            if fields.is_empty() {
                return;
            }
            if !d.invert && fields.len() == 1 {
                // Single field without invert: emit flat entries for optimal Concord matching
                out.extend(fields.into_iter().next().unwrap_or_default());
            } else {
                let exprs: Vec<String> = fields.into_iter().map(combine_or).collect();
                out.push(combine_and(exprs, d.invert));
            }
        }
        SrsRule::Logical(_) => {
            if let Some(expr) = rule_to_single_expr(rule) {
                out.push(expr);
            }
        }
    }
}

fn rule_to_single_expr(rule: &SrsRule) -> Option<String> {
    match rule {
        SrsRule::Default(d) => {
            let fields = default_rule_field_groups(d);
            if fields.is_empty() {
                return None;
            }
            let exprs: Vec<String> = fields.into_iter().map(combine_or).collect();
            Some(combine_and(exprs, d.invert))
        }
        SrsRule::Logical(l) => {
            let sub: Vec<String> = l.rules.iter().filter_map(rule_to_single_expr).collect();
            if sub.is_empty() {
                return None;
            }
            let combined = match l.mode {
                LogicalMode::And => combine_and(sub, false),
                LogicalMode::Or => combine_or(sub),
            };
            if l.invert {
                Some(format!("NOT,(({combined}))"))
            } else {
                Some(combined)
            }
        }
    }
}

fn default_rule_field_groups(d: &SrsDefaultRule) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut push_group = |atoms: Vec<String>| {
        if !atoms.is_empty() {
            groups.push(atoms);
        }
    };

    push_group(
        d.network
            .iter()
            .map(|n| format!("NETWORK,{}", n.to_ascii_uppercase()))
            .collect(),
    );

    // Same-family domain matchers OR together within a default rule.
    let mut domain_atoms: Vec<String> = Vec::new();
    domain_atoms.extend(
        d.domain
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("DOMAIN,{s}")),
    );
    domain_atoms.extend(d.domain_suffix.iter().filter_map(|s| {
        let trimmed = s.trim_start_matches('.');
        (!trimmed.is_empty()).then(|| format!("DOMAIN-SUFFIX,{trimmed}"))
    }));
    domain_atoms.extend(
        d.domain_keyword
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("DOMAIN-KEYWORD,{s}")),
    );
    domain_atoms.extend(
        d.domain_regex
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("DOMAIN-REGEX,{s}")),
    );
    push_group(domain_atoms);

    push_group(
        d.source_ip_cidr
            .iter()
            .map(|c| format!("SRC-IP-CIDR,{c}"))
            .collect(),
    );
    push_group(
        d.ip_cidr
            .iter()
            .map(|c| {
                if c.contains(':') {
                    format!("IP-CIDR6,{c},no-resolve")
                } else {
                    format!("IP-CIDR,{c},no-resolve")
                }
            })
            .collect(),
    );

    // Same-family source port matchers OR together within a default rule.
    let mut source_port_atoms: Vec<String> = Vec::new();
    source_port_atoms.extend(d.source_port.iter().map(|p| format!("SRC-PORT,{p}")));
    source_port_atoms.extend(
        d.source_port_range
            .iter()
            .filter_map(|r| parse_singbox_port_range(r).ok())
            .map(|(s, e)| format!("SRC-PORT,{s}-{e}")),
    );
    push_group(source_port_atoms);

    // Same-family destination port matchers OR together within a default rule.
    let mut port_atoms: Vec<String> = Vec::new();
    port_atoms.extend(d.port.iter().map(|p| format!("DST-PORT,{p}")));
    port_atoms.extend(
        d.port_range
            .iter()
            .filter_map(|r| parse_singbox_port_range(r).ok())
            .map(|(s, e)| format!("DST-PORT,{s}-{e}")),
    );
    push_group(port_atoms);

    push_group(
        d.process_name
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-NAME,{s}"))
            .collect(),
    );
    push_group(
        d.process_path
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH,{s}"))
            .collect(),
    );
    push_group(
        d.process_path_regex
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| format!("PROCESS-PATH-REGEX,{s}"))
            .collect(),
    );

    groups
}

fn combine_or(mut atoms: Vec<String>) -> String {
    if atoms.len() == 1 {
        atoms.remove(0)
    } else {
        let inner = atoms
            .into_iter()
            .map(|a| format!("({a})"))
            .collect::<Vec<_>>()
            .join(",");
        format!("OR,({inner})")
    }
}

fn combine_and(mut exprs: Vec<String>, invert: bool) -> String {
    let base = if exprs.len() == 1 {
        exprs.remove(0)
    } else {
        let inner = exprs
            .into_iter()
            .map(|e| format!("({e})"))
            .collect::<Vec<_>>()
            .join(",");
        format!("AND,({inner})")
    };
    if invert {
        format!("NOT,(({base}))")
    } else {
        base
    }
}

// ============================================================================
// Clean-room `.srs` Binary Encoder (for tests & fixture generation)
// ============================================================================

/// Encodes an `SrsRuleSet` into valid `.srs` binary bytes (clean-room fixture generator).
pub fn encode_srs(set: &SrsRuleSet) -> Result<Vec<u8>, SrsError> {
    if !(1..=4).contains(&set.version) {
        return Err(SrsError::UnsupportedValue(format!(
            "unsupported .srs version {}",
            set.version
        )));
    }
    let mut raw = Vec::new();
    write_uvarint(&mut raw, set.rules.len() as u64);
    for rule in &set.rules {
        encode_rule(&mut raw, rule)?;
    }

    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&SRS_MAGIC);
    out.push(set.version);
    let mut enc = ZlibEncoder::new(out, Compression::default());
    enc.write_all(&raw)
        .map_err(|e| SrsError::Invalid(format!("zlib encode failed: {e}")))?;
    enc.finish()
        .map_err(|e| SrsError::Invalid(format!("zlib finish failed: {e}")))
}

fn write_uvarint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    write_uvarint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn write_string_list(out: &mut Vec<u8>, list: &[String]) {
    write_uvarint(out, list.len() as u64);
    for s in list {
        write_string(out, s);
    }
}

fn write_u16_list(out: &mut Vec<u8>, list: &[u16]) {
    write_uvarint(out, list.len() as u64);
    for &p in list {
        out.extend_from_slice(&p.to_be_bytes());
    }
}

fn encode_rule(out: &mut Vec<u8>, rule: &SrsRule) -> Result<(), SrsError> {
    match rule {
        SrsRule::Default(d) => {
            out.push(0x00);
            if !d.network.is_empty() {
                out.push(0x01);
                write_string_list(out, &d.network);
            }
            if !d.domain.is_empty() || !d.domain_suffix.is_empty() {
                out.push(0x02);
                encode_domain_trie(out, &d.domain, &d.domain_suffix);
            }
            if !d.domain_keyword.is_empty() {
                out.push(0x03);
                write_string_list(out, &d.domain_keyword);
            }
            if !d.domain_regex.is_empty() {
                out.push(0x04);
                write_string_list(out, &d.domain_regex);
            }
            if !d.source_ip_cidr.is_empty() {
                out.push(0x05);
                encode_ipset(out, &d.source_ip_cidr)?;
            }
            if !d.ip_cidr.is_empty() {
                out.push(0x06);
                encode_ipset(out, &d.ip_cidr)?;
            }
            if !d.source_port.is_empty() {
                out.push(0x07);
                write_u16_list(out, &d.source_port);
            }
            if !d.source_port_range.is_empty() {
                out.push(0x08);
                write_string_list(out, &d.source_port_range);
            }
            if !d.port.is_empty() {
                out.push(0x09);
                write_u16_list(out, &d.port);
            }
            if !d.port_range.is_empty() {
                out.push(0x0A);
                write_string_list(out, &d.port_range);
            }
            if !d.process_name.is_empty() {
                out.push(0x0B);
                write_string_list(out, &d.process_name);
            }
            if !d.process_path.is_empty() {
                out.push(0x0C);
                write_string_list(out, &d.process_path);
            }
            if !d.process_path_regex.is_empty() {
                out.push(0x0D);
                write_string_list(out, &d.process_path_regex);
            }
            out.push(0xFF);
            out.push(u8::from(d.invert));
            Ok(())
        }
        SrsRule::Logical(l) => {
            out.push(0x01);
            out.push(match l.mode {
                LogicalMode::And => 0x00,
                LogicalMode::Or => 0x01,
            });
            write_uvarint(out, l.rules.len() as u64);
            for sub in &l.rules {
                encode_rule(out, sub)?;
            }
            out.push(u8::from(l.invert));
            Ok(())
        }
    }
}

#[derive(Default)]
struct TrieNode {
    children: BTreeMap<u8, TrieNode>,
    is_leaf: bool,
}

fn encode_domain_trie(out: &mut Vec<u8>, domains: &[String], suffixes: &[String]) {
    let mut root = TrieNode::default();
    for d in domains {
        if d.is_empty() {
            continue;
        }
        let mut node = &mut root;
        for &b in d.as_bytes().iter().rev() {
            node = node.children.entry(b).or_default();
        }
        node.is_leaf = true;
    }
    for s in suffixes {
        let stripped = s.trim_start_matches('.');
        if stripped.is_empty() {
            continue;
        }
        let mut node = &mut root;
        for &b in stripped.as_bytes().iter().rev() {
            node = node.children.entry(b).or_default();
        }
        node = node.children.entry(0x00).or_default();
        node.is_leaf = true;
    }

    // BFS serialization into leaves bitmap, label_bitmaps, and labels
    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmaps: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();
    let mut queue: VecDeque<&TrieNode> = VecDeque::new();
    queue.push_back(&root);

    let mut node_id = 0usize;
    let mut bm_pos = 0usize;

    while let Some(node) = queue.pop_front() {
        if node.is_leaf {
            set_bit(&mut leaves, node_id);
        }
        for (&ch, child) in &node.children {
            labels.push(ch);
            // Edge bit is 0 (already 0 in bitmap)
            bm_pos += 1;
            queue.push_back(child);
        }
        // Node terminator bit is 1
        set_bit(&mut label_bitmaps, bm_pos);
        bm_pos += 1;
        node_id += 1;
    }

    out.push(1u8); // trie version 1
    write_uvarint(out, leaves.len() as u64);
    for w in leaves {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, label_bitmaps.len() as u64);
    for w in label_bitmaps {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, labels.len() as u64);
    out.extend_from_slice(&labels);
}

fn encode_ipset(out: &mut Vec<u8>, cidrs: &[String]) -> Result<(), SrsError> {
    let mut ranges: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(cidrs.len());
    for c in cidrs {
        let parsed = concord_config::net::parse_cidr(c.trim())
            .map_err(|_| SrsError::Invalid(format!("invalid CIDR \"{c}\" for .srs IPSet")))?;
        match parsed.addr {
            IpAddr::V4(v4) => {
                let prefix = parsed.prefix;
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                let start = u32::from(v4) & mask;
                let end = start | !mask;
                ranges.push((start.to_be_bytes().to_vec(), end.to_be_bytes().to_vec()));
            }
            IpAddr::V6(v6) => {
                let prefix = parsed.prefix;
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                let start = u128::from(v6) & mask;
                let end = start | !mask;
                ranges.push((start.to_be_bytes().to_vec(), end.to_be_bytes().to_vec()));
            }
        }
    }

    out.push(1u8); // IPSet version 1
    out.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
    for (from, to) in ranges {
        write_uvarint(out, from.len() as u64);
        out.extend_from_slice(&from);
        write_uvarint(out, to.len() as u64);
        out.extend_from_slice(&to);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_srs_v1_domain_trie_and_optimal_behavior() {
        let set = SrsRuleSet {
            version: 1,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                domain: vec!["exact.example.com".into(), "api.test.org".into()],
                domain_suffix: vec!["blocked.invalid".into(), "sub.example.net".into()],
                ..Default::default()
            })],
        };
        let bytes = encode_srs(&set).unwrap();
        let decoded = parse_srs(&bytes).unwrap();
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.rules.len(), 1);
        let SrsRule::Default(d) = &decoded.rules[0] else {
            panic!("expected default rule");
        };
        let mut doms = d.domain.clone();
        doms.sort();
        assert_eq!(doms, vec!["api.test.org", "exact.example.com"]);
        let mut sufs = d.domain_suffix.clone();
        sufs.sort();
        assert_eq!(sufs, vec!["blocked.invalid", "sub.example.net"]);

        let provider = srs_to_concord_provider(&decoded);
        assert_eq!(provider.behavior, ConcordProviderBehavior::Domain);
        assert!(provider.payload.contains(&"exact.example.com".to_owned()));
        assert!(provider.payload.contains(&"+.blocked.invalid".to_owned()));
    }

    #[test]
    fn roundtrip_srs_v2_ipset_v4_v6_and_optimal_behavior() {
        let set = SrsRuleSet {
            version: 2,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                ip_cidr: vec![
                    "10.0.0.0/8".into(),
                    "192.0.2.1/32".into(),
                    "2001:db8::/32".into(),
                ],
                ..Default::default()
            })],
        };
        let bytes = encode_srs(&set).unwrap();
        let decoded = parse_srs(&bytes).unwrap();
        assert_eq!(decoded.version, 2);
        let provider = srs_to_concord_provider(&decoded);
        assert_eq!(provider.behavior, ConcordProviderBehavior::IpCidr);
        assert_eq!(
            provider.payload,
            vec!["10.0.0.0/8", "192.0.2.1/32", "2001:db8::/32"]
        );
    }

    #[test]
    fn roundtrip_srs_v3_classical_and_logical() {
        let set = SrsRuleSet {
            version: 3,
            rules: vec![
                SrsRule::Default(SrsDefaultRule {
                    domain_keyword: vec!["ads".into()],
                    domain_regex: vec!["^track\\.[a-z]+$".into()],
                    source_ip_cidr: vec!["192.168.1.0/24".into()],
                    port: vec![443, 8443],
                    port_range: vec!["1000:2000".into()],
                    ..Default::default()
                }),
                SrsRule::Logical(SrsLogicalRule {
                    mode: LogicalMode::Or,
                    rules: vec![
                        SrsRule::Default(SrsDefaultRule {
                            network: vec!["tcp".into()],
                            port: vec![80],
                            ..Default::default()
                        }),
                        SrsRule::Default(SrsDefaultRule {
                            domain: vec!["special.local".into()],
                            invert: true,
                            ..Default::default()
                        }),
                    ],
                    invert: true,
                }),
            ],
        };
        let bytes = encode_srs(&set).unwrap();
        let decoded = parse_srs(&bytes).unwrap();
        assert_eq!(decoded.version, 3);
        let provider = srs_to_concord_provider(&decoded);
        assert_eq!(provider.behavior, ConcordProviderBehavior::Classical);
        assert_eq!(provider.payload.len(), 2);
        assert_eq!(
            provider.payload[0],
            "AND,((OR,((DOMAIN-KEYWORD,ads),(DOMAIN-REGEX,^track\\.[a-z]+$))),(SRC-IP-CIDR,192.168.1.0/24),(OR,((DST-PORT,443),(DST-PORT,8443),(DST-PORT,1000-2000))))"
        );
        assert!(provider.payload[1].starts_with("NOT,((OR,("));
    }

    #[test]
    fn p1_1_same_family_matchers_or_not_and_in_classical_srs() {
        // 1. Remote .srs (always classical): domain + domain_suffix must emit flat OR lines, never AND
        let set = SrsRuleSet {
            version: 1,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                domain: vec!["localhost".into()],
                domain_suffix: vec!["other.invalid".into()],
                ..Default::default()
            })],
        };
        let bytes = encode_srs(&set).unwrap();
        let decoded = parse_srs(&bytes).unwrap();
        let classical = srs_to_classical_lines(&decoded.rules);
        assert_eq!(
            classical,
            vec!["DOMAIN,localhost", "DOMAIN-SUFFIX,other.invalid"]
        );

        // 2. All four domain matchers with invert -> NOT,((OR,(...)))
        let dom_all = SrsRuleSet {
            version: 2,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                domain: vec!["a.example".into()],
                domain_suffix: vec!["b.example".into()],
                domain_keyword: vec!["kw".into()],
                domain_regex: vec!["^c\\..*$".into()],
                invert: true,
                ..Default::default()
            })],
        };
        let lines = srs_to_classical_lines(&dom_all.rules);
        assert_eq!(
            lines,
            vec![
                "NOT,((OR,((DOMAIN,a.example),(DOMAIN-SUFFIX,b.example),(DOMAIN-KEYWORD,kw),(DOMAIN-REGEX,^c\\..*$))))"
            ]
        );

        // 3. port + port_range and source_port + source_port_range OR within their own families,
        //    and AND only across distinct families.
        let ports_only = SrsRuleSet {
            version: 2,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                port: vec![443],
                port_range: vec!["8000:8080".into()],
                ..Default::default()
            })],
        };
        assert_eq!(
            srs_to_classical_lines(&ports_only.rules),
            vec!["DST-PORT,443", "DST-PORT,8000-8080"]
        );

        let src_ports_only = SrsRuleSet {
            version: 2,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                source_port: vec![1234],
                source_port_range: vec!["2000:2010".into()],
                ..Default::default()
            })],
        };
        assert_eq!(
            srs_to_classical_lines(&src_ports_only.rules),
            vec!["SRC-PORT,1234", "SRC-PORT,2000-2010"]
        );

        let cross_family = SrsRuleSet {
            version: 3,
            rules: vec![SrsRule::Default(SrsDefaultRule {
                domain: vec!["a.example".into()],
                domain_suffix: vec!["b.example".into()],
                port: vec![443],
                port_range: vec!["8000:8080".into()],
                source_port: vec![1234],
                source_port_range: vec!["2000:2010".into()],
                ..Default::default()
            })],
        };
        assert_eq!(
            srs_to_classical_lines(&cross_family.rules),
            vec![
                "AND,((OR,((DOMAIN,a.example),(DOMAIN-SUFFIX,b.example))),(OR,((SRC-PORT,1234),(SRC-PORT,2000-2010))),(OR,((DST-PORT,443),(DST-PORT,8000-8080))))"
            ]
        );
    }

    #[test]
    fn srs_rejects_bad_magic_bad_version_and_unsupported_item() {
        assert!(matches!(parse_srs(b"BAD\x01"), Err(SrsError::Invalid(_))));
        assert!(matches!(
            parse_srs(b"SRS\x63"),
            Err(SrsError::UnsupportedValue(_))
        ));

        // Craft raw stream with 1 default rule containing unsupported item 0x0E (package_name)
        let mut raw = Vec::new();
        write_uvarint(&mut raw, 1);
        raw.push(0x00); // default rule
        raw.push(0x0E); // package_name
        write_string_list(&mut raw, &["com.example.app".to_owned()]);
        raw.push(0xFF);
        raw.push(0x00);

        let mut blob = Vec::new();
        blob.extend_from_slice(&SRS_MAGIC);
        blob.push(1);
        let mut enc = ZlibEncoder::new(blob, Compression::default());
        enc.write_all(&raw).unwrap();
        let bytes = enc.finish().unwrap();

        assert!(matches!(
            parse_srs(&bytes),
            Err(SrsError::EngineUnsupported(_))
        ));
    }

    #[test]
    fn ip_range_splitting_handles_arbitrary_ranges() {
        let mut out = Vec::new();
        // 10.0.0.1 ..= 10.0.0.4 -> /32, /31, /32
        split_ipv4_range(
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            u32::from(Ipv4Addr::new(10, 0, 0, 4)),
            &mut out,
        );
        assert_eq!(out, vec!["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/32"]);
    }
}
