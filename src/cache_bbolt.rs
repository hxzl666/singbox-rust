//! Pure safe Rust reader/writer for BoltDB / `sagernet/bbolt` v2 files.
//!
//! Designed for byte-level bidirectional compatibility with upstream
//! `sing-box v1.14.11` (`github.com/sagernet/bbolt@2ab7bd6d2bff`) `cache.db`
//! in 100% safe Rust without raw pointers or `mmap`.
//!
//! Physical layout (little-endian):
//! - Page 0 & Page 1: dual meta pages (`flags = 0x04`), ping-ponged by `txid % 2`,
//!   checksummed with FNV-1a 64-bit over `meta[0..56]` (`page[16..72]`).
//! - Page header (16B): `<u64 id, u16 flags, u16 count, u32 overflow>`.
//! - Meta payload (64B at offset 16):
//!   `<u32 magic=0xED0CDAED, u32 version=2, u32 pagesize, u32 flags,
//!     u64 root_pgid, u64 root_seq, u64 freelist_pgid, u64 pgid_hwm,
//!     u64 txid, u64 checksum>`.
//! - Branch page (`flags = 0x01`): `count` elements of 16B
//!   `<u32 pos, u32 ksize, u64 child_pgid>`, where key starts at `elem_off + pos`.
//! - Leaf page (`flags = 0x02`): `count` elements of 16B
//!   `<u32 eflags, u32 pos, u32 ksize, u32 vsize>`, where key starts at
//!   `elem_off + pos` and value follows immediately at `kstart + ksize`.
//!   When `eflags & 0x01 != 0`, the entry is a sub-bucket whose value starts with
//!   `<u64 broot, u64 bseq>`; if `broot == 0`, `value[16..]` is an inline leaf page.
//! - Freelist page (`flags = 0x10`): `count` `u64` pgids (if `count == 0xFFFF`,
//!   the first `u64` at offset 16 stores the real length).

use std::collections::{BTreeMap, HashSet};

use anyhow::{anyhow, bail, Result};

pub const BBOLT_MAGIC: u32 = 0xED0C_DAED;
pub const BBOLT_VERSION: u32 = 2;
pub const DEFAULT_PAGE_SIZE: usize = 4096;
pub const MIN_PAGE_SIZE: usize = 4096;
pub const MAX_PAGE_SIZE: usize = 65536;
pub const MAX_BBOLT_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 16;

const PAGE_HEADER_SIZE: usize = 16;
const META_SIZE: usize = 64;
const LEAF_ELEM_SIZE: usize = 16;
const BRANCH_ELEM_SIZE: usize = 16;
const BUCKET_HEADER_SIZE: usize = 16;

const PAGE_FLAG_BRANCH: u16 = 0x01;
const PAGE_FLAG_LEAF: u16 = 0x02;
const PAGE_FLAG_META: u16 = 0x04;
const PAGE_FLAG_FREELIST: u16 = 0x10;

const LEAF_FLAG_BUCKET: u32 = 0x01;
const VALID_PAGE_SIZES: [usize; 5] = [4096, 8192, 16384, 32768, 65536];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BboltEntry {
    Value(Vec<u8>),
    Bucket(BboltTree),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BboltTree {
    pub sequence: u64,
    pub entries: BTreeMap<Vec<u8>, BboltEntry>,
}

impl BboltTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get_value(&self, key: &[u8]) -> Option<&[u8]> {
        match self.entries.get(key) {
            Some(BboltEntry::Value(v)) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn set_value(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.entries
            .insert(key.into(), BboltEntry::Value(value.into()));
    }

    pub fn remove(&mut self, key: &[u8]) -> Option<BboltEntry> {
        self.entries.remove(key)
    }

    pub fn get_bucket(&self, key: &[u8]) -> Option<&BboltTree> {
        match self.entries.get(key) {
            Some(BboltEntry::Bucket(b)) => Some(b),
            _ => None,
        }
    }

    pub fn get_bucket_mut(&mut self, key: &[u8]) -> Option<&mut BboltTree> {
        match self.entries.get_mut(key) {
            Some(BboltEntry::Bucket(b)) => Some(b),
            _ => None,
        }
    }

    pub fn ensure_bucket(&mut self, key: impl Into<Vec<u8>>) -> &mut BboltTree {
        let k = key.into();
        let needs_create = !matches!(self.entries.get(&k), Some(BboltEntry::Bucket(_)));
        if needs_create {
            self.entries.insert(k.clone(), BboltEntry::Bucket(BboltTree::new()));
        }
        match self.entries.get_mut(&k) {
            Some(BboltEntry::Bucket(b)) => b,
            _ => unreachable!(),
        }
    }

    pub fn iter_values(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries.iter().filter_map(|(k, v)| match v {
            BboltEntry::Value(bytes) => Some((k.as_slice(), bytes.as_slice())),
            BboltEntry::Bucket(_) => None,
        })
    }

    pub fn iter_buckets(&self) -> impl Iterator<Item = (&[u8], &BboltTree)> {
        self.entries.iter().filter_map(|(k, v)| match v {
            BboltEntry::Bucket(b) => Some((k.as_slice(), b)),
            BboltEntry::Value(_) => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BboltFile {
    pub pagesize: usize,
    pub txid: u64,
    pub root: BboltTree,
}

/// FNV-1a 64-bit checksum matching Go `hash/fnv.New64a()` used by bbolt meta pages.
pub fn fnv64a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let slice = buf
        .get(off..off.checked_add(2).ok_or_else(|| anyhow!("bbolt: offset overflow"))?)
        .ok_or_else(|| anyhow!("bbolt: truncated u16 at offset {off}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off.checked_add(4).ok_or_else(|| anyhow!("bbolt: offset overflow"))?)
        .ok_or_else(|| anyhow!("bbolt: truncated u32 at offset {off}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let slice = buf
        .get(off..off.checked_add(8).ok_or_else(|| anyhow!("bbolt: offset overflow"))?)
        .ok_or_else(|| anyhow!("bbolt: truncated u64 at offset {off}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn is_valid_pagesize(ps: usize) -> bool {
    ps.is_power_of_two() && (MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&ps)
}

#[derive(Debug, Clone, Copy)]
struct PageHeader {
    id: u64,
    flags: u16,
    count: u16,
    overflow: u32,
}

fn parse_page_header(page: &[u8]) -> Result<PageHeader> {
    if page.len() < PAGE_HEADER_SIZE {
        bail!("bbolt: page too short for header ({} bytes)", page.len());
    }
    Ok(PageHeader {
        id: read_u64_le(page, 0)?,
        flags: read_u16_le(page, 8)?,
        count: read_u16_le(page, 10)?,
        overflow: read_u32_le(page, 12)?,
    })
}

#[derive(Debug, Clone, Copy)]
struct MetaPage {
    pagesize: usize,
    _flags: u32,
    root_pgid: u64,
    root_seq: u64,
    freelist_pgid: u64,
    pgid_hwm: u64,
    txid: u64,
}

fn parse_meta_at(data: &[u8], expected_pgid: u64, expected_pagesize: usize) -> Option<MetaPage> {
    let off = (expected_pgid as usize).checked_mul(expected_pagesize)?;
    let end = off.checked_add(PAGE_HEADER_SIZE + META_SIZE)?;
    let slice = data.get(off..end)?;
    let hdr = parse_page_header(slice).ok()?;
    if hdr.id != expected_pgid || hdr.flags != PAGE_FLAG_META {
        return None;
    }
    let meta = &slice[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + META_SIZE];
    let magic = read_u32_le(meta, 0).ok()?;
    let version = read_u32_le(meta, 4).ok()?;
    let pagesize = read_u32_le(meta, 8).ok()? as usize;
    let flags = read_u32_le(meta, 12).ok()?;
    let root_pgid = read_u64_le(meta, 16).ok()?;
    let root_seq = read_u64_le(meta, 24).ok()?;
    let freelist_pgid = read_u64_le(meta, 32).ok()?;
    let pgid_hwm = read_u64_le(meta, 40).ok()?;
    let txid = read_u64_le(meta, 48).ok()?;
    let checksum = read_u64_le(meta, 56).ok()?;

    if magic != BBOLT_MAGIC || version != BBOLT_VERSION || pagesize != expected_pagesize {
        return None;
    }
    if !is_valid_pagesize(pagesize) {
        return None;
    }
    if fnv64a(&meta[..56]) != checksum {
        return None;
    }
    if pgid_hwm < 2 {
        return None;
    }
    let required_bytes = usize::try_from(pgid_hwm).ok()?.checked_mul(pagesize)?;
    if required_bytes > data.len() {
        return None;
    }
    if root_pgid < 2 || root_pgid >= pgid_hwm {
        return None;
    }
    if freelist_pgid != 0 && (freelist_pgid < 2 || freelist_pgid >= pgid_hwm) {
        return None;
    }

    Some(MetaPage {
        pagesize,
        _flags: flags,
        root_pgid,
        root_seq,
        freelist_pgid,
        pgid_hwm,
        txid,
    })
}

/// Fast heuristic check for whether `data` starts with a valid bbolt v2 meta page.
pub fn looks_like_bbolt(data: &[u8]) -> bool {
    if data.len() < MIN_PAGE_SIZE * 2 || data.len() > MAX_BBOLT_FILE_BYTES {
        return false;
    }
    for ps in VALID_PAGE_SIZES {
        if parse_meta_at(data, 0, ps).is_some() || parse_meta_at(data, 1, ps).is_some() {
            return true;
        }
    }
    false
}

pub struct BboltReader;

impl BboltReader {
    pub fn parse(data: &[u8]) -> Result<BboltFile> {
        if data.len() > MAX_BBOLT_FILE_BYTES {
            bail!(
                "bbolt: file too large ({} bytes, max {MAX_BBOLT_FILE_BYTES})",
                data.len()
            );
        }
        if data.len() < MIN_PAGE_SIZE * 2 {
            bail!(
                "bbolt: file too small ({} bytes, min {})",
                data.len(),
                MIN_PAGE_SIZE * 2
            );
        }

        // Check meta0 and meta1 across supported power-of-two page sizes.
        let mut best: Option<MetaPage> = None;
        for ps in VALID_PAGE_SIZES {
            if data.len() < ps * 2 {
                continue;
            }
            let m0 = parse_meta_at(data, 0, ps);
            let m1 = parse_meta_at(data, 1, ps);
            let candidate = match (m0, m1) {
                (Some(a), Some(b)) => Some(if b.txid > a.txid { b } else { a }),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            if let Some(m) = candidate {
                if best.is_none_or(|cur| m.txid > cur.txid) {
                    best = Some(m);
                }
            }
        }
        let meta = best.ok_or_else(|| anyhow!("bbolt: no valid meta page found"))?;

        // Validate freelist page header when present (supporting 0xFFFF extended count).
        if meta.freelist_pgid != 0 {
            Self::validate_freelist(data, &meta)?;
        }

        let mut root = BboltTree {
            sequence: meta.root_seq,
            entries: BTreeMap::new(),
        };
        let mut visited = HashSet::new();
        Self::read_page_into(data, &meta, meta.root_pgid, 0, &mut visited, &mut root)?;

        Ok(BboltFile {
            pagesize: meta.pagesize,
            txid: meta.txid,
            root,
        })
    }

    fn validate_freelist(data: &[u8], meta: &MetaPage) -> Result<()> {
        let page = Self::page_span(data, meta, meta.freelist_pgid)?;
        let hdr = parse_page_header(page)?;
        if hdr.flags != PAGE_FLAG_FREELIST {
            bail!(
                "bbolt: freelist pgid {} has unexpected flags 0x{:x}",
                meta.freelist_pgid,
                hdr.flags
            );
        }
        let (count, list_off) = if hdr.count == 0xFFFF {
            let real_len = read_u64_le(page, PAGE_HEADER_SIZE)?;
            let count_usize =
                usize::try_from(real_len).map_err(|_| anyhow!("bbolt: freelist count overflow"))?;
            (count_usize, PAGE_HEADER_SIZE + 8)
        } else {
            (hdr.count as usize, PAGE_HEADER_SIZE)
        };
        let needed = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(list_off))
            .ok_or_else(|| anyhow!("bbolt: freelist byte size overflow"))?;
        if needed > page.len() {
            bail!(
                "bbolt: freelist count {count} exceeds page span ({} bytes)",
                page.len()
            );
        }
        Ok(())
    }

    fn page_span<'a>(data: &'a [u8], meta: &MetaPage, pgid: u64) -> Result<&'a [u8]> {
        if pgid < 2 || pgid >= meta.pgid_hwm {
            bail!(
                "bbolt: pgid {pgid} out of bounds (hwm={})",
                meta.pgid_hwm
            );
        }
        let pgid_usize = usize::try_from(pgid).map_err(|_| anyhow!("bbolt: pgid overflow"))?;
        let start = pgid_usize
            .checked_mul(meta.pagesize)
            .ok_or_else(|| anyhow!("bbolt: page offset overflow"))?;
        let first_end = start
            .checked_add(meta.pagesize)
            .ok_or_else(|| anyhow!("bbolt: page end overflow"))?;
        let first_page = data
            .get(start..first_end)
            .ok_or_else(|| anyhow!("bbolt: truncated page {pgid}"))?;
        let hdr = parse_page_header(first_page)?;
        let span_pages = u64::from(hdr.overflow)
            .checked_add(1)
            .ok_or_else(|| anyhow!("bbolt: overflow count wrap"))?;
        let end_pgid = pgid
            .checked_add(span_pages)
            .ok_or_else(|| anyhow!("bbolt: page span pgid overflow"))?;
        if end_pgid > meta.pgid_hwm {
            bail!(
                "bbolt: page {pgid} overflow span ({span_pages} pages) exceeds hwm {}",
                meta.pgid_hwm
            );
        }
        let span_bytes = usize::try_from(span_pages)
            .ok()
            .and_then(|p| p.checked_mul(meta.pagesize))
            .ok_or_else(|| anyhow!("bbolt: page span bytes overflow"))?;
        let end = start
            .checked_add(span_bytes)
            .ok_or_else(|| anyhow!("bbolt: page span end overflow"))?;
        data.get(start..end)
            .ok_or_else(|| anyhow!("bbolt: truncated overflow page {pgid}"))
    }

    fn read_page_into(
        data: &[u8],
        meta: &MetaPage,
        pgid: u64,
        depth: usize,
        visited: &mut HashSet<u64>,
        out: &mut BboltTree,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            bail!("bbolt: tree depth exceeds limit ({MAX_TREE_DEPTH})");
        }
        if !visited.insert(pgid) {
            bail!("bbolt: cycle detected at pgid {pgid}");
        }
        let page = Self::page_span(data, meta, pgid)?;
        let hdr = parse_page_header(page)?;
        match hdr.flags {
            PAGE_FLAG_BRANCH => {
                let count = hdr.count as usize;
                let elems_end = PAGE_HEADER_SIZE
                    .checked_add(
                        count
                            .checked_mul(BRANCH_ELEM_SIZE)
                            .ok_or_else(|| anyhow!("bbolt: branch elems overflow"))?,
                    )
                    .ok_or_else(|| anyhow!("bbolt: branch elems end overflow"))?;
                if elems_end > page.len() {
                    bail!("bbolt: branch page {pgid} truncated elements");
                }
                for i in 0..count {
                    let elem_off = PAGE_HEADER_SIZE + i * BRANCH_ELEM_SIZE;
                    let pos = read_u32_le(page, elem_off)? as usize;
                    let ksize = read_u32_le(page, elem_off + 4)? as usize;
                    let child_pgid = read_u64_le(page, elem_off + 8)?;
                    let kstart = elem_off
                        .checked_add(pos)
                        .ok_or_else(|| anyhow!("bbolt: branch key offset overflow"))?;
                    let kend = kstart
                        .checked_add(ksize)
                        .ok_or_else(|| anyhow!("bbolt: branch key end overflow"))?;
                    if kend > page.len() {
                        bail!("bbolt: branch page {pgid} elem {i} key out of bounds");
                    }
                    Self::read_page_into(data, meta, child_pgid, depth + 1, visited, out)?;
                }
                Ok(())
            }
            PAGE_FLAG_LEAF => Self::read_leaf_slice(data, meta, page, depth, visited, out),
            other => bail!("bbolt: unexpected page {pgid} flags 0x{other:x}"),
        }
    }

    fn read_leaf_slice(
        data: &[u8],
        meta: &MetaPage,
        page: &[u8],
        depth: usize,
        visited: &mut HashSet<u64>,
        out: &mut BboltTree,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            bail!("bbolt: tree depth exceeds limit ({MAX_TREE_DEPTH})");
        }
        let hdr = parse_page_header(page)?;
        if hdr.flags != PAGE_FLAG_LEAF {
            bail!("bbolt: expected leaf page flags 0x02, got 0x{:x}", hdr.flags);
        }
        let count = hdr.count as usize;
        let elems_end = PAGE_HEADER_SIZE
            .checked_add(
                count
                    .checked_mul(LEAF_ELEM_SIZE)
                    .ok_or_else(|| anyhow!("bbolt: leaf elems overflow"))?,
            )
            .ok_or_else(|| anyhow!("bbolt: leaf elems end overflow"))?;
        if elems_end > page.len() {
            bail!("bbolt: leaf page truncated elements");
        }
        for i in 0..count {
            let elem_off = PAGE_HEADER_SIZE + i * LEAF_ELEM_SIZE;
            let eflags = read_u32_le(page, elem_off)?;
            let pos = read_u32_le(page, elem_off + 4)? as usize;
            let ksize = read_u32_le(page, elem_off + 8)? as usize;
            let vsize = read_u32_le(page, elem_off + 12)? as usize;

            let kstart = elem_off
                .checked_add(pos)
                .ok_or_else(|| anyhow!("bbolt: leaf key offset overflow"))?;
            let kend = kstart
                .checked_add(ksize)
                .ok_or_else(|| anyhow!("bbolt: leaf key end overflow"))?;
            let vend = kend
                .checked_add(vsize)
                .ok_or_else(|| anyhow!("bbolt: leaf val end overflow"))?;
            let key = page
                .get(kstart..kend)
                .ok_or_else(|| anyhow!("bbolt: leaf key out of bounds"))?
                .to_vec();
            let val = page
                .get(kend..vend)
                .ok_or_else(|| anyhow!("bbolt: leaf val out of bounds"))?;

            if eflags & LEAF_FLAG_BUCKET != 0 {
                if val.len() < BUCKET_HEADER_SIZE {
                    bail!("bbolt: sub-bucket value too short ({} bytes)", val.len());
                }
                let broot = read_u64_le(val, 0)?;
                let bseq = read_u64_le(val, 8)?;
                let mut sub = BboltTree {
                    sequence: bseq,
                    entries: BTreeMap::new(),
                };
                if broot == 0 {
                    // Inline bucket leaf page immediately follows the 16B bucket header.
                    let inline_page = &val[BUCKET_HEADER_SIZE..];
                    Self::read_leaf_slice(data, meta, inline_page, depth + 1, visited, &mut sub)?;
                } else {
                    Self::read_page_into(data, meta, broot, depth + 1, visited, &mut sub)?;
                }
                out.entries.insert(key, BboltEntry::Bucket(sub));
            } else {
                out.entries.insert(key, BboltEntry::Value(val.to_vec()));
            }
        }
        Ok(())
    }
}

struct EncodedLeafItem {
    key: Vec<u8>,
    eflags: u32,
    val: Vec<u8>,
}

pub struct BboltWriter;

impl BboltWriter {
    /// Encode `tree` into a valid, compact, deterministic bbolt v2 byte image.
    ///
    /// - `pagesize` must be a power of two in `[4096, 65536]`.
    /// - `next_txid` specifies the minimum active transaction id written to meta pages
    ///   (preserving monotonic `txid` across rewrites, with `page.id == txid % 2`).
    pub fn encode(tree: &BboltTree, pagesize: usize, next_txid: u64) -> Result<Vec<u8>> {
        if !is_valid_pagesize(pagesize) {
            bail!("bbolt: invalid pagesize {pagesize}");
        }

        // Pages 0 (meta0), 1 (meta1), 2 (empty freelist).
        let mut buf: Vec<u8> = vec![0u8; pagesize * 3];
        // Write empty freelist header at page 2.
        let fl_off = pagesize * 2;
        write_page_header(&mut buf[fl_off..fl_off + PAGE_HEADER_SIZE], 2, PAGE_FLAG_FREELIST, 0, 0);

        let mut next_pgid: u64 = 3;
        let root_pgid = Self::write_bucket(tree, pagesize, &mut buf, &mut next_pgid)?;
        let pgid_hwm = next_pgid;

        // Go bbolt maps meta page id = txid % 2. Write two consistent meta pages
        // whose active page has txid >= next_txid.max(2) and matches page.id == txid % 2.
        let active_txid = next_txid.max(2);
        let prev_txid = active_txid - 1;
        let (txid0, txid1) = if active_txid % 2 == 0 {
            (active_txid, prev_txid)
        } else {
            (prev_txid, active_txid)
        };

        write_meta_page(
            &mut buf[0..pagesize],
            0,
            pagesize,
            root_pgid,
            tree.sequence,
            2,
            pgid_hwm,
            txid0,
        );
        write_meta_page(
            &mut buf[pagesize..pagesize * 2],
            1,
            pagesize,
            root_pgid,
            tree.sequence,
            2,
            pgid_hwm,
            txid1,
        );

        Ok(buf)
    }

    fn is_inlineable(bucket: &BboltTree, pagesize: usize) -> Option<usize> {
        // Matching Go bbolt Bucket.inlineable():
        // 1) Must not contain any nested sub-buckets.
        // 2) Serialized inline leaf page size must be <= pagesize / 4.
        let max_inline = pagesize / 4;
        let mut size = PAGE_HEADER_SIZE;
        for (k, entry) in &bucket.entries {
            match entry {
                BboltEntry::Bucket(_) => return None,
                BboltEntry::Value(v) => {
                    size = size.checked_add(LEAF_ELEM_SIZE)?;
                    size = size.checked_add(k.len())?;
                    size = size.checked_add(v.len())?;
                    if size > max_inline {
                        return None;
                    }
                }
            }
        }
        Some(size)
    }

    fn encode_inline_leaf(bucket: &BboltTree) -> Result<Vec<u8>> {
        let count = bucket.entries.len();
        if count > u16::MAX as usize {
            bail!("bbolt: inline leaf exceeds u16::MAX entries");
        }
        let mut total_payload = 0usize;
        for (k, entry) in &bucket.entries {
            if let BboltEntry::Value(v) = entry {
                total_payload += k.len() + v.len();
            }
        }
        let total = PAGE_HEADER_SIZE + count * LEAF_ELEM_SIZE + total_payload;
        let mut out = vec![0u8; total];
        write_page_header(&mut out[..PAGE_HEADER_SIZE], 0, PAGE_FLAG_LEAF, count as u16, 0);
        let mut data_off = PAGE_HEADER_SIZE + count * LEAF_ELEM_SIZE;
        for (i, (k, entry)) in bucket.entries.iter().enumerate() {
            let BboltEntry::Value(v) = entry else {
                unreachable!("inline bucket contains only values");
            };
            let elem_off = PAGE_HEADER_SIZE + i * LEAF_ELEM_SIZE;
            let pos = (data_off - elem_off) as u32;
            write_u32_le(&mut out[elem_off..elem_off + 4], 0);
            write_u32_le(&mut out[elem_off + 4..elem_off + 8], pos);
            write_u32_le(&mut out[elem_off + 8..elem_off + 12], k.len() as u32);
            write_u32_le(&mut out[elem_off + 12..elem_off + 16], v.len() as u32);
            out[data_off..data_off + k.len()].copy_from_slice(k);
            data_off += k.len();
            out[data_off..data_off + v.len()].copy_from_slice(v);
            data_off += v.len();
        }
        Ok(out)
    }

    fn write_bucket(
        bucket: &BboltTree,
        pagesize: usize,
        buf: &mut Vec<u8>,
        next_pgid: &mut u64,
    ) -> Result<u64> {
        // Prepare all leaf items in strictly sorted order (from BTreeMap).
        let mut items = Vec::with_capacity(bucket.entries.len());
        for (k, entry) in &bucket.entries {
            match entry {
                BboltEntry::Value(v) => {
                    items.push(EncodedLeafItem {
                        key: k.clone(),
                        eflags: 0,
                        val: v.clone(),
                    });
                }
                BboltEntry::Bucket(sub) => {
                    if Self::is_inlineable(sub, pagesize).is_some() {
                        let inline_leaf = Self::encode_inline_leaf(sub)?;
                        let mut val = Vec::with_capacity(BUCKET_HEADER_SIZE + inline_leaf.len());
                        val.extend_from_slice(&0u64.to_le_bytes()); // broot = 0 (inline)
                        val.extend_from_slice(&sub.sequence.to_le_bytes());
                        val.extend_from_slice(&inline_leaf);
                        items.push(EncodedLeafItem {
                            key: k.clone(),
                            eflags: LEAF_FLAG_BUCKET,
                            val,
                        });
                    } else {
                        let sub_root = Self::write_bucket(sub, pagesize, buf, next_pgid)?;
                        let mut val = Vec::with_capacity(BUCKET_HEADER_SIZE);
                        val.extend_from_slice(&sub_root.to_le_bytes());
                        val.extend_from_slice(&sub.sequence.to_le_bytes());
                        items.push(EncodedLeafItem {
                            key: k.clone(),
                            eflags: LEAF_FLAG_BUCKET,
                            val,
                        });
                    }
                }
            }
        }

        // Empty bucket: single empty leaf page.
        if items.is_empty() {
            let pgid = *next_pgid;
            *next_pgid += 1;
            let start = buf.len();
            buf.resize(start + pagesize, 0);
            write_page_header(&mut buf[start..start + PAGE_HEADER_SIZE], pgid, PAGE_FLAG_LEAF, 0, 0);
            return Ok(pgid);
        }

        // Pack items into leaf pages (80% fill limit; single oversized item gets its own overflow span).
        let fill_limit = (pagesize * 4) / 5;
        let mut leaf_groups: Vec<Vec<usize>> = Vec::new();
        let mut cur_group: Vec<usize> = Vec::new();
        let mut cur_bytes = PAGE_HEADER_SIZE;

        for (idx, item) in items.iter().enumerate() {
            let item_bytes = LEAF_ELEM_SIZE + item.key.len() + item.val.len();
            let single_total = PAGE_HEADER_SIZE + item_bytes;
            if single_total > pagesize {
                if !cur_group.is_empty() {
                    leaf_groups.push(std::mem::take(&mut cur_group));
                    cur_bytes = PAGE_HEADER_SIZE;
                }
                leaf_groups.push(vec![idx]);
                continue;
            }
            if !cur_group.is_empty()
                && (cur_bytes + item_bytes > fill_limit || cur_group.len() >= u16::MAX as usize)
            {
                leaf_groups.push(std::mem::take(&mut cur_group));
                cur_bytes = PAGE_HEADER_SIZE;
            }
            cur_group.push(idx);
            cur_bytes += item_bytes;
        }
        if !cur_group.is_empty() {
            leaf_groups.push(cur_group);
        }

        // Emit leaf pages and collect (first_key, pgid) pairs for parent branch level.
        let mut level: Vec<(Vec<u8>, u64)> = Vec::with_capacity(leaf_groups.len());
        for group in leaf_groups {
            let pgid = *next_pgid;
            let count = group.len();
            let payload_bytes: usize = group
                .iter()
                .map(|&i| items[i].key.len() + items[i].val.len())
                .sum();
            let needed = PAGE_HEADER_SIZE + count * LEAF_ELEM_SIZE + payload_bytes;
            let span_pages = needed.div_ceil(pagesize).max(1);
            *next_pgid += span_pages as u64;

            let start = buf.len();
            buf.resize(start + span_pages * pagesize, 0);
            let page = &mut buf[start..start + span_pages * pagesize];
            write_page_header(
                &mut page[..PAGE_HEADER_SIZE],
                pgid,
                PAGE_FLAG_LEAF,
                count as u16,
                (span_pages - 1) as u32,
            );
            let mut data_off = PAGE_HEADER_SIZE + count * LEAF_ELEM_SIZE;
            for (slot, &idx) in group.iter().enumerate() {
                let item = &items[idx];
                let elem_off = PAGE_HEADER_SIZE + slot * LEAF_ELEM_SIZE;
                let pos = (data_off - elem_off) as u32;
                write_u32_le(&mut page[elem_off..elem_off + 4], item.eflags);
                write_u32_le(&mut page[elem_off + 4..elem_off + 8], pos);
                write_u32_le(&mut page[elem_off + 8..elem_off + 12], item.key.len() as u32);
                write_u32_le(&mut page[elem_off + 12..elem_off + 16], item.val.len() as u32);
                page[data_off..data_off + item.key.len()].copy_from_slice(&item.key);
                data_off += item.key.len();
                page[data_off..data_off + item.val.len()].copy_from_slice(&item.val);
                data_off += item.val.len();
            }
            let min_key = items[group[0]].key.clone();
            level.push((min_key, pgid));
        }

        // Build branch levels bottom-up until a single root page remains.
        while level.len() > 1 {
            let mut branch_groups: Vec<Vec<usize>> = Vec::new();
            let mut cur_group: Vec<usize> = Vec::new();
            let mut cur_bytes = PAGE_HEADER_SIZE;

            for (idx, (k, _)) in level.iter().enumerate() {
                let elem_bytes = BRANCH_ELEM_SIZE + k.len();
                let single_total = PAGE_HEADER_SIZE + elem_bytes;
                if single_total > pagesize {
                    if !cur_group.is_empty() {
                        branch_groups.push(std::mem::take(&mut cur_group));
                        cur_bytes = PAGE_HEADER_SIZE;
                    }
                    branch_groups.push(vec![idx]);
                    continue;
                }
                if !cur_group.is_empty()
                    && (cur_bytes + elem_bytes > fill_limit
                        || cur_group.len() >= u16::MAX as usize)
                {
                    branch_groups.push(std::mem::take(&mut cur_group));
                    cur_bytes = PAGE_HEADER_SIZE;
                }
                cur_group.push(idx);
                cur_bytes += elem_bytes;
            }
            if !cur_group.is_empty() {
                branch_groups.push(cur_group);
            }

            // Rebalance tail branch page if it has only 1 child and previous has >= 3
            // (aligning with Go bbolt `minKeysPerPage = 2` for branch nodes).
            if branch_groups.len() >= 2 {
                let last_idx = branch_groups.len() - 1;
                if branch_groups[last_idx].len() == 1 && branch_groups[last_idx - 1].len() >= 3 {
                    let moved = branch_groups[last_idx - 1].pop().unwrap();
                    branch_groups[last_idx].insert(0, moved);
                }
            }

            let mut next_level: Vec<(Vec<u8>, u64)> = Vec::with_capacity(branch_groups.len());
            for group in branch_groups {
                let pgid = *next_pgid;
                let count = group.len();
                let key_bytes: usize = group.iter().map(|&i| level[i].0.len()).sum();
                let needed = PAGE_HEADER_SIZE + count * BRANCH_ELEM_SIZE + key_bytes;
                let span_pages = needed.div_ceil(pagesize).max(1);
                *next_pgid += span_pages as u64;

                let start = buf.len();
                buf.resize(start + span_pages * pagesize, 0);
                let page = &mut buf[start..start + span_pages * pagesize];
                write_page_header(
                    &mut page[..PAGE_HEADER_SIZE],
                    pgid,
                    PAGE_FLAG_BRANCH,
                    count as u16,
                    (span_pages - 1) as u32,
                );
                let mut data_off = PAGE_HEADER_SIZE + count * BRANCH_ELEM_SIZE;
                for (slot, &idx) in group.iter().enumerate() {
                    let (ref key, child_pgid) = level[idx];
                    let elem_off = PAGE_HEADER_SIZE + slot * BRANCH_ELEM_SIZE;
                    let pos = (data_off - elem_off) as u32;
                    write_u32_le(&mut page[elem_off..elem_off + 4], pos);
                    write_u32_le(&mut page[elem_off + 4..elem_off + 8], key.len() as u32);
                    write_u64_le(&mut page[elem_off + 8..elem_off + 16], child_pgid);
                    page[data_off..data_off + key.len()].copy_from_slice(key);
                    data_off += key.len();
                }
                let min_key = level[group[0]].0.clone();
                next_level.push((min_key, pgid));
            }
            level = next_level;
        }

        Ok(level[0].1)
    }
}

fn write_u16_le(dst: &mut [u8], v: u16) {
    dst.copy_from_slice(&v.to_le_bytes());
}

fn write_u32_le(dst: &mut [u8], v: u32) {
    dst.copy_from_slice(&v.to_le_bytes());
}

fn write_u64_le(dst: &mut [u8], v: u64) {
    dst.copy_from_slice(&v.to_le_bytes());
}

fn write_page_header(dst: &mut [u8], id: u64, flags: u16, count: u16, overflow: u32) {
    write_u64_le(&mut dst[0..8], id);
    write_u16_le(&mut dst[8..10], flags);
    write_u16_le(&mut dst[10..12], count);
    write_u32_le(&mut dst[12..16], overflow);
}

#[allow(clippy::too_many_arguments)]
fn write_meta_page(
    page: &mut [u8],
    pgid: u64,
    pagesize: usize,
    root_pgid: u64,
    root_seq: u64,
    freelist_pgid: u64,
    pgid_hwm: u64,
    txid: u64,
) {
    write_page_header(&mut page[..PAGE_HEADER_SIZE], pgid, PAGE_FLAG_META, 0, 0);
    let meta = &mut page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + META_SIZE];
    write_u32_le(&mut meta[0..4], BBOLT_MAGIC);
    write_u32_le(&mut meta[4..8], BBOLT_VERSION);
    write_u32_le(&mut meta[8..12], pagesize as u32);
    write_u32_le(&mut meta[12..16], 0); // array freelist flags = 0
    write_u64_le(&mut meta[16..24], root_pgid);
    write_u64_le(&mut meta[24..32], root_seq);
    write_u64_le(&mut meta[32..40], freelist_pgid);
    write_u64_le(&mut meta[40..48], pgid_hwm);
    write_u64_le(&mut meta[48..56], txid);
    let csum = fnv64a(&meta[..56]);
    write_u64_le(&mut meta[56..64], csum);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbolt_empty_and_single_roundtrip() {
        // Empty root tree
        let empty = BboltTree::new();
        let bytes = BboltWriter::encode(&empty, DEFAULT_PAGE_SIZE, 2).unwrap();
        assert!(looks_like_bbolt(&bytes));
        assert_eq!(bytes.len() % DEFAULT_PAGE_SIZE, 0);
        let parsed = BboltReader::parse(&bytes).unwrap();
        assert_eq!(parsed.pagesize, DEFAULT_PAGE_SIZE);
        assert_eq!(parsed.txid, 2);
        assert_eq!(parsed.root, empty);

        // Single bucket + single KV
        let mut single = BboltTree::new();
        single.ensure_bucket(b"selected").set_value(b"proxy", b"direct");
        let bytes2 = BboltWriter::encode(&single, DEFAULT_PAGE_SIZE, parsed.txid + 1).unwrap();
        let parsed2 = BboltReader::parse(&bytes2).unwrap();
        assert_eq!(parsed2.txid, 3);
        assert_eq!(parsed2.root, single);
        assert_eq!(
            parsed2.root.get_bucket(b"selected").unwrap().get_value(b"proxy"),
            Some(b"direct".as_slice())
        );
    }

    #[test]
    fn bbolt_5000_keys_multilevel_branch_roundtrip() {
        let mut root = BboltTree::new();
        let big = root.ensure_bucket(b"fakeip_domain4");
        for i in 0u32..5000 {
            let k = format!("host-{i:05}.example.test");
            let v = [198, 18, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8];
            big.set_value(k.into_bytes(), v.to_vec());
        }
        let bytes = BboltWriter::encode(&root, DEFAULT_PAGE_SIZE, 10).unwrap();
        // 5000 keys must produce multiple pages and at least a 2-level branch tree.
        assert!(bytes.len() > DEFAULT_PAGE_SIZE * 40);
        let parsed = BboltReader::parse(&bytes).unwrap();
        assert_eq!(parsed.txid, 10);
        assert_eq!(parsed.root, root);
        let got = parsed.root.get_bucket(b"fakeip_domain4").unwrap();
        assert_eq!(got.entries.len(), 5000);
        assert_eq!(
            got.get_value(b"host-04999.example.test"),
            Some([198, 18, (4999 >> 8) as u8, (4999 & 0xff) as u8].as_slice())
        );
    }

    #[test]
    fn bbolt_32kb_overflow_and_inline_bucket() {
        let mut root = BboltTree::new();
        // Small leaf-only bucket -> encoded inline (< pagesize/4).
        root.ensure_bucket(b"clash_mode").set_value(b"default", b"global");
        // Nested sub-bucket (must NOT be inline even if small).
        root.ensure_bucket(b"dns_cache")
            .ensure_bucket(b"p1")
            .set_value(b"\x00\x01ok.test.", b"wire-payload");
        // 32 KiB overflow value in rule_set bucket.
        let big_val: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
        root.ensure_bucket(b"rule_set").set_value(b"geoip-cn", big_val.clone());

        for ps in [4096usize, 8192, 16384] {
            let bytes = BboltWriter::encode(&root, ps, 5).unwrap();
            let parsed = BboltReader::parse(&bytes).unwrap();
            assert_eq!(parsed.pagesize, ps);
            assert_eq!(parsed.root, root);
            assert_eq!(
                parsed.root.get_bucket(b"rule_set").unwrap().get_value(b"geoip-cn"),
                Some(big_val.as_slice())
            );
        }
    }

    #[test]
    fn bbolt_corrupt_truncated_cycle_no_panic() {
        // Empty / short / random garbage
        assert!(BboltReader::parse(&[]).is_err());
        assert!(BboltReader::parse(&[0u8; 4096]).is_err());
        assert!(BboltReader::parse(&[0xABu8; 16384]).is_err());

        let mut root = BboltTree::new();
        root.ensure_bucket(b"selected").set_value(b"a", b"b");
        let valid = BboltWriter::encode(&root, DEFAULT_PAGE_SIZE, 4).unwrap();

        // Corrupt meta0 checksum -> reader falls back to meta1 cleanly.
        let mut corrupt_m0 = valid.clone();
        corrupt_m0[20] ^= 0xFF;
        let recovered = BboltReader::parse(&corrupt_m0).unwrap();
        assert_eq!(recovered.txid, 3);
        assert_eq!(recovered.root, root);

        // Corrupt BOTH meta checksums -> Err, no panic.
        let mut corrupt_both = corrupt_m0.clone();
        corrupt_both[DEFAULT_PAGE_SIZE + 20] ^= 0xFF;
        assert!(BboltReader::parse(&corrupt_both).is_err());

        // Truncated file -> Err, no panic.
        assert!(BboltReader::parse(&valid[..valid.len() - 10]).is_err());

        // Self-referencing branch cycle (page 3 -> branch pointing back to page 3).
        let mut cyclic = valid.clone();
        let p3 = DEFAULT_PAGE_SIZE * 3;
        write_page_header(&mut cyclic[p3..p3 + PAGE_HEADER_SIZE], 3, PAGE_FLAG_BRANCH, 1, 0);
        write_u32_le(&mut cyclic[p3 + 16..p3 + 20], 16); // pos
        write_u32_le(&mut cyclic[p3 + 20..p3 + 24], 1); // ksize
        write_u64_le(&mut cyclic[p3 + 24..p3 + 32], 3); // child_pgid = 3 (self-cycle!)
        cyclic[p3 + 32] = b'x';
        let err = BboltReader::parse(&cyclic).unwrap_err().to_string();
        assert!(err.contains("cycle"), "expected cycle error, got: {err}");

        // Out-of-bounds leaf pos/vsize -> Err, no panic.
        let mut oob = valid.clone();
        write_page_header(&mut oob[p3..p3 + PAGE_HEADER_SIZE], 3, PAGE_FLAG_LEAF, 1, 0);
        write_u32_le(&mut oob[p3 + 16..p3 + 20], 0);
        write_u32_le(&mut oob[p3 + 20..p3 + 24], u32::MAX);
        write_u32_le(&mut oob[p3 + 24..p3 + 28], 10);
        write_u32_le(&mut oob[p3 + 28..p3 + 32], 10);
        assert!(BboltReader::parse(&oob).is_err());
    }

    #[test]
    fn bbolt_unknown_bucket_passthrough() {
        let mut root = BboltTree::new();
        root.ensure_bucket(b"group_expand").set_value(b"grp1", b"\x01");
        root.ensure_bucket(b"\x00other-ns")
            .ensure_bucket(b"selected")
            .set_value(b"s", b"m");
        root.ensure_bucket(b"selected").set_value(b"main", b"node1");

        let bytes = BboltWriter::encode(&root, DEFAULT_PAGE_SIZE, 2).unwrap();
        let mut parsed = BboltReader::parse(&bytes).unwrap();
        // Modify only "selected" and re-encode; unknown buckets must survive verbatim.
        parsed
            .root
            .ensure_bucket(b"selected")
            .set_value(b"main", b"node2");
        let bytes2 = BboltWriter::encode(&parsed.root, parsed.pagesize, parsed.txid + 1).unwrap();
        let parsed2 = BboltReader::parse(&bytes2).unwrap();
        assert_eq!(
            parsed2.root.get_bucket(b"group_expand").unwrap().get_value(b"grp1"),
            Some(b"\x01".as_slice())
        );
        assert_eq!(
            parsed2
                .root
                .get_bucket(b"\x00other-ns")
                .unwrap()
                .get_bucket(b"selected")
                .unwrap()
                .get_value(b"s"),
            Some(b"m".as_slice())
        );
        assert_eq!(
            parsed2.root.get_bucket(b"selected").unwrap().get_value(b"main"),
            Some(b"node2".as_slice())
        );
    }

    #[test]
    fn bbolt_upstream_singbox_cow_roundtrip_if_present() {
        let upstream = std::path::Path::new(
            "/home/hatch/workspace/singbox-rust-align/upstream/sing-box-1.14.11-linux-amd64/sing-box",
        );
        if !upstream.exists() {
            return;
        }
        // Build a rich bbolt database (including >500 keys multi-page bucket + clash_mode + selected + group_expand)
        // and verify locked upstream sing-box 1.14.11 opens it cleanly, serves our stored mode & selector,
        // performs a live CoW write transaction via Clash API, and we read back both upstream's new write
        // and all our untouched buckets intact!
        let dir = std::env::temp_dir().join(format!(
            "singbox-c1-bbolt-upstream-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("cache.db");

        let mut root = BboltTree::new();
        root.ensure_bucket(b"clash_mode").set_value(b"default", b"global");
        root.ensure_bucket(b"group_expand").set_value(b"proxy", b"\x01");
        root.ensure_bucket(b"\x00other-ns")
            .ensure_bucket(b"selected")
            .set_value(b"other", b"node");
        // Populate `selected` with 600+ keys so it spans multiple leaf pages + branch root;
        // upstream sing-box must traverse our branch B+Tree to read "proxy"="b" and then
        // CoW-update "proxy"="a" while preserving all 600 sibling entries and `\x00other-ns`.
        let sel = root.ensure_bucket(b"selected");
        sel.set_value(b"proxy", b"b");
        for i in 0u32..600 {
            sel.set_value(format!("k-{i:04}").into_bytes(), format!("val-{i:04}").into_bytes());
        }
        let encoded = BboltWriter::encode(&root, DEFAULT_PAGE_SIZE, 2).unwrap();
        std::fs::write(&db_path, &encoded).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api_port = listener.local_addr().unwrap().port();
        drop(listener);

        let cfg_path = dir.join("cfg.json");
        let cfg = serde_json::json!({
            "log": {"level": "debug"},
            "outbounds": [
                {"type": "direct", "tag": "a"},
                {"type": "direct", "tag": "b"},
                {"type": "selector", "tag": "proxy", "outbounds": ["a", "b"], "default": "a"}
            ],
            "route": {
                "rules": [
                    {"clash_mode": "global", "outbound": "a"},
                    {"clash_mode": "rule", "outbound": "b"}
                ]
            },
            "experimental": {
                "clash_api": {"external_controller": format!("127.0.0.1:{api_port}")},
                "cache_file": {"enabled": true, "path": db_path.to_string_lossy()}
            }
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

        let child = std::process::Command::new(upstream)
            .args(["run", "-c", cfg_path.to_str().unwrap()])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        // Wait for Clash API readiness
        let mut ready = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect(("127.0.0.1", api_port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(ready, "upstream sing-box Clash API failed to start");

        let http_req = |req: &str| -> String {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(("127.0.0.1", api_port)).unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };

        let parse_http_json = |resp: &str| -> serde_json::Value {
            let body = resp
                .split_once("\r\n\r\n")
                .map(|(_, b)| b)
                .unwrap_or(resp);
            serde_json::from_str(body)
                .unwrap_or_else(|e| panic!("failed to parse JSON body ({e}): {resp}"))
        };

        // 1. Verify upstream read our stored selector "proxy" == "b" and mode == "global".
        let proxy_resp = http_req(&format!(
            "GET /proxies/proxy HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nConnection: close\r\n\r\n"
        ));
        let proxy_json = parse_http_json(&proxy_resp);
        assert_eq!(
            proxy_json["now"].as_str(),
            Some("b"),
            "upstream did not read our bbolt selected=b: {proxy_resp}"
        );
        let cfg_resp = http_req(&format!(
            "GET /configs HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nConnection: close\r\n\r\n"
        ));
        let cfg_json = parse_http_json(&cfg_resp);
        assert_eq!(
            cfg_json["mode"].as_str().map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("global"),
            "upstream did not read our bbolt mode=global: {cfg_resp}"
        );

        // 2. Trigger live CoW write transactions in upstream bbolt (select "a" and mode "rule").
        let put_body = r#"{"name":"a"}"#;
        let put_resp = http_req(&format!(
            "PUT /proxies/proxy HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
            put_body.len()
        ));
        assert!(put_resp.contains("204"), "PUT /proxies/proxy failed: {put_resp}");

        let patch_body = r#"{"mode":"rule"}"#;
        let patch_resp = http_req(&format!(
            "PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_body}",
            patch_body.len()
        ));
        assert!(patch_resp.contains("204"), "PATCH /configs failed: {patch_resp}");

        // Gracefully terminate upstream sing-box and inspect its logs.
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let output = child.wait_with_output().unwrap();
        let logs = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !logs.contains("resetDB") && !logs.to_ascii_lowercase().contains("corrupt"),
            "upstream sing-box reported DB reset/corruption:\n{logs}"
        );

        // 3. Re-read the upstream-mutated cache.db with our pure-Rust BboltReader!
        let mutated = std::fs::read(&db_path).unwrap();
        let parsed = BboltReader::parse(&mutated).unwrap();
        assert!(parsed.txid > 2, "upstream CoW commit must advance txid");
        assert_eq!(
            parsed.root.get_bucket(b"selected").unwrap().get_value(b"proxy"),
            Some(b"a".as_slice())
        );
        assert_eq!(
            parsed
                .root
                .get_bucket(b"clash_mode")
                .unwrap()
                .get_value(b"default")
                .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase()),
            Some("rule".to_string())
        );
        assert_eq!(
            parsed.root.get_bucket(b"group_expand").unwrap().get_value(b"proxy"),
            Some(b"\x01".as_slice())
        );
        assert_eq!(
            parsed.root.get_bucket(b"selected").unwrap().entries.len(),
            601
        );
        assert_eq!(
            parsed
                .root
                .get_bucket(b"\x00other-ns")
                .unwrap()
                .get_bucket(b"selected")
                .unwrap()
                .get_value(b"other"),
            Some(b"node".as_slice())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
