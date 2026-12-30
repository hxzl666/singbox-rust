//! VMess legacy protocol (`alter_id > 0`), client + server.
//!
//! Wire format as implemented by sing-box 1.14.11 / sing-vmess (verified
//! by packet capture + interop, 2026-12-28):
//! - Alter IDs: `id[0] = uuid`,
//!   `id[n+1] = MD5(id[n] || "16167dc8-16b6-4e6d-b8bb-65dd68113a81")`
//!   (note: a different salt from the cmd-key salt). The sing-vmess
//!   client authenticates with `id[1]` whenever `alter_id > 0`; the
//!   server accepts any ID in the chain up to `alter_id` (other legacy
//!   clients pick randomly). `alter_id = 0` never reaches this module
//!   (AEAD path in proto_vmess.rs is untouched).
//! - Auth (16B): `HMAC-MD5(key = chosen alter ID, msg = timestamp BE64)`.
//!   Server window ±120s. Server-side auths are single-use: the
//!   precomputed window table entry is consumed on first match, so a
//!   replayed auth block is rejected (see `LegacyAuthValidator`).
//! - Header: same plain layout as AEAD VMess, encrypted AES-128-CFB with
//!   key `MD5(primary_uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`
//!   (primary UUID, not the chosen alter ID) and IV
//!   `MD5(ts || ts || ts || ts)` (ts = BE64 auth timestamp).
//! - Body securities (legacy header pairs with any body security):
//!   - `aes-128-cfb` (1, `auto` default), opt=0x01: one continuous
//!     AES-128-CFB stream (data_key/data_iv) over chunk framing
//!     `[u16 BE len][FNV1a32(data)][data]`, len = 4 + data len.
//!   - `none`/`zero` (5), opt=0x00: raw unchunked stream.
//!   - `aes-128-gcm` (3) / `chacha20-poly1305` (4), opt=0x05: AEAD
//!     chunks `[u16 BE len XOR shake128(data_iv) mask][AEAD(data)]`,
//!     nonce = counter BE16 || data_iv[2..12].
//! - Response: 4-byte header `[resp_header, opt, 0, 0]` encrypted
//!   AES-128-CFB with key `MD5(data_key)`, IV `MD5(data_iv)`. For
//!   security 1 the same CFB stream continues over the chunk framing;
//!   for 5 the body is raw; for 3/4 AEAD chunks use key
//!   `MD5(data_key)`, nonce IV `MD5(data_iv)`, length mask
//!   `shake128(MD5(data_iv))`.
//! - UDP (cmd=2): one chunk per datagram for securities 1/3/4. For
//!   security 5 (raw) there is no datagram framing upstream either;
//!   datagrams are sent raw and reads return whatever arrives —
//!   labelled approximation, TCP is the verified path.

use crate::core::{Addr, BoxStream, UdpSession};
use crate::proto_vmess::aes128_encrypt_block;
use crate::transport::bridged;
use aes_gcm::aead::{Aead as _, KeyInit as _};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rand::Rng as _;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SEC_AES128CFB: u8 = 1;
pub const SEC_AES128GCM: u8 = 3;
pub const SEC_CHACHA: u8 = 4;
pub const SEC_NONE: u8 = 5;
const CMD_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const ALTER_SALT: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";
const AUTH_WINDOW_SECS: u64 = 120;

pub fn security_of_legacy(name: &str) -> Result<u8> {
    match name {
        "auto" | "aes-128-cfb" => Ok(SEC_AES128CFB),
        "aes-128-gcm" => Ok(SEC_AES128GCM),
        "chacha20-poly1305" => Ok(SEC_CHACHA),
        "none" | "zero" => Ok(SEC_NONE),
        other => Err(anyhow!(
            "vmess alter_id>0 with security {other} unsupported (auto/aes-128-cfb/aes-128-gcm/chacha20-poly1305/none/zero)"
        )),
    }
}

fn opt_of(security: u8) -> u8 {
    match security {
        SEC_AES128CFB => 0x01,
        SEC_AES128GCM | SEC_CHACHA => 0x05,
        _ => 0x00,
    }
}

fn md5_of(parts: &[&[u8]]) -> [u8; 16] {
    let mut ctx = md5::Context::new();
    for p in parts {
        ctx.consume(p);
    }
    ctx.compute().0
}

fn cmd_key(id: &[u8; 16]) -> [u8; 16] {
    md5_of(&[id, CMD_SALT])
}

/// Primary UUID plus `alter_id` derived IDs (alter salt, not cmd salt).
pub fn alter_chain(uuid: &[u8; 16], alter_id: u32) -> Vec<[u8; 16]> {
    let mut chain = vec![*uuid];
    for _ in 0..alter_id {
        let next = md5_of(&[chain.last().unwrap(), ALTER_SALT]);
        chain.push(next);
    }
    chain
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..16].copy_from_slice(&md5_of(&[key]));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let inner = md5_of(&[&ipad, msg]);
    md5_of(&[&opad, &inner])
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn legacy_auth(id: &[u8; 16], ts: u64) -> [u8; 16] {
    hmac_md5(id, &ts.to_be_bytes())
}

/// Number of timestamps in the ±120s acceptance window.
const AUTH_WINDOW_TS_COUNT: u64 = 2 * AUTH_WINDOW_SECS + 1;
/// Hard cap on precomputed auth-table entries per inbound user set.
/// Bounds memory and total generation work; a user set needing more
/// (e.g. >4 users at alter_id=1024, or >64 users at alter_id=64)
/// fails closed with a warning instead of falling back to
/// per-connection scanning.
const MAX_LEGACY_AUTH_ENTRIES: usize = 1_048_576;
/// Hard cap on precomputed auth-table entries across *all* cached
/// validators combined (VMESS-RSS-01). Each validator reserves its
/// full window-table size (`total_ids * 241`) from this process-wide
/// budget before building the table; the reservation is released
/// only when the validator is dropped. When the budget cannot cover
/// a user set, LRU cached validators' tables are evicted to make
/// room (see `validator_for`); if it still cannot fit — e.g. other
/// validators are in flight — that user set fails closed and
/// retries on the next connection. Together with
/// [`MAX_CONSUMED_AUTHS`] this bounds legacy-auth memory: at most
/// 1,048,576 table entries (~40 B/entry payload, ~82 MB of hash
/// buckets at full load, ~1.5x transiently during rehash) plus
/// 1,048,576 consumed entries (~24 B/entry, ~50 MB of buckets) —
/// roughly 175 MB worst case, inside the 512 MB RSS target, instead
/// of the previous 4 validators x 1,048,576 table entries plus the
/// consumed registry (several hundred MB).
const MAX_TOTAL_LEGACY_AUTH_ENTRIES: usize = 1_048_576;
/// Distinct legacy user sets (inbounds) whose precomputed tables are
/// cached. Evicting a validator only drops its table (rebuilt on next
/// use); consumed-auth state lives in the process-global
/// [`ConsumedAuths`] registry shared by every cached validator, so
/// eviction can never reopen the replay window. The entry budget
/// above, not this count, is the memory bound.
const MAX_CACHED_VALIDATORS: usize = 4;
/// Cap on remembered consumed auth blocks. Entries only ever come
/// from *successful* authentications and expire with the ±120s
/// window, so this bounds memory at ~tens of MB worst case. When the
/// registry is full of unexpired entries, new legacy auths fail
/// closed instead of evicting an unexpired entry (which would reopen
/// replay for that block).
const MAX_CONSUMED_AUTHS: usize = 1_048_576;

/// Process-global set of already-consumed legacy auth blocks,
/// shared across all cached validators (all legacy user sets).
///
/// This is what makes single-use survive validator-cache eviction:
/// a validator rebuilt after eviction regenerates the full window
/// table including already-used blocks, but `identify_at` consults
/// this registry before accepting, so a block consumed under any
/// user set stays rejected until its timestamp leaves the window.
/// It also serialises concurrent submissions of the same block
/// across *different* user sets (same UUID in two inbounds): the
/// check-and-insert is one critical section, exactly one wins.
/// A process restart still clears it (upstream has the same
/// property; the 120s window bounds the exposure).
struct ConsumedAuths {
    inner: Mutex<ConsumedAuthsInner>,
    max_entries: usize,
}

#[derive(Default)]
struct ConsumedAuthsInner {
    /// auth block -> auth timestamp (replayable until ts + window).
    entries: HashMap<[u8; 16], u64>,
    last_prune_now: u64,
}

impl ConsumedAuths {
    fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(ConsumedAuthsInner::default()),
            max_entries,
        }
    }

    /// Atomically record `auth` (timestamp `ts`) as consumed at wall
    /// time `now`. Returns false when the block was already consumed
    /// and is still inside its replay window, or when the registry
    /// is full of unexpired entries (fail closed, never evict an
    /// unexpired entry).
    fn try_consume(&self, auth: &[u8; 16], ts: u64, now: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        // Expire out-of-window entries at most once per second.
        if now > inner.last_prune_now {
            inner.last_prune_now = now;
            inner
                .entries
                .retain(|_, entry_ts| entry_ts.saturating_add(AUTH_WINDOW_SECS) >= now);
        }
        if let Some(entry_ts) = inner.entries.get(auth) {
            if entry_ts.saturating_add(AUTH_WINDOW_SECS) >= now {
                return false;
            }
            // Expired leftover (prune is throttled): replace below.
        } else if inner.entries.len() >= self.max_entries {
            tracing::warn!(
                max_entries = self.max_entries,
                "vmess legacy: consumed-auth registry full, rejecting legacy auth (fail closed)"
            );
            return false;
        }
        inner.entries.insert(*auth, ts);
        true
    }
}

/// Process-wide budget of precomputed auth-table entries shared by
/// every cached validator (VMESS-RSS-01). A validator reserves its
/// full window-table size up front; the RAII reservation is released
/// when the validator is dropped, so tables held by in-flight
/// connections keep counting until they actually go away — eviction
/// from the cache alone never overcommits the budget.
struct AuthTableBudget {
    used: Mutex<usize>,
    max_entries: usize,
}

impl AuthTableBudget {
    fn new(max_entries: usize) -> Self {
        Self {
            used: Mutex::new(0),
            max_entries,
        }
    }

    fn available(&self) -> usize {
        self.max_entries.saturating_sub(*self.used.lock().unwrap())
    }

    fn try_reserve(self: &Arc<Self>, entries: usize) -> Option<BudgetReservation> {
        let mut used = self.used.lock().unwrap();
        if entries > self.max_entries.saturating_sub(*used) {
            return None;
        }
        *used += entries;
        Some(BudgetReservation {
            budget: self.clone(),
            entries,
        })
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        *self.used.lock().unwrap()
    }
}

struct BudgetReservation {
    budget: Arc<AuthTableBudget>,
    entries: usize,
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap();
        *used = used.saturating_sub(self.entries);
    }
}

/// Entries a user set's full window table needs
/// (`total_ids * AUTH_WINDOW_TS_COUNT`), or `None` on overflow.
fn needed_entries_for(users: &[([u8; 16], u32)]) -> Option<usize> {
    let total_ids: u64 = users
        .iter()
        .filter(|(_, alter_id)| *alter_id > 0)
        .map(|(_, alter_id)| *alter_id as u64 + 1)
        .sum();
    total_ids
        .checked_mul(AUTH_WINDOW_TS_COUNT)
        .and_then(|n| usize::try_from(n).ok())
}

/// Precomputed legacy-auth validator for one inbound user set.
///
/// Fixes VMESS-01 (replay) and VMESS-02 (CPU amplification):
/// - The auth table for the whole ±120s window (every alter ID x
///   every timestamp) is generated once and then extended
///   incrementally as wall time advances, so generation cost is
///   bounded by elapsed time (at most `total_ids` HMAC-MD5 per second
///   after the initial build), never by connection count. An
///   unauthenticated miss is a single hash lookup. The previous
///   implementation recomputed up to ~(alter_id+1) x 242 HMACs for
///   *every* connection (alter_id=1024: ~248k HMACs per connection).
/// - A matching entry is consumed on first use: removed from the
///   table *and* recorded in the shared [`ConsumedAuths`] registry,
///   so the same auth block cannot be replayed even after this
///   validator is evicted from the cache and its table regenerated,
///   nor under a different user set containing the same UUID.
///   Entries expire with the window (pruned once their timestamp
///   leaves ±120s) and the table is capacity-capped per validator
///   (`MAX_LEGACY_AUTH_ENTRIES`) and across all validators combined
///   (`MAX_TOTAL_LEGACY_AUTH_ENTRIES` shared budget, LRU table
///   eviction, fail closed when uncovered). This is the
///   upstream single-use timed-validator semantics: a client whose
///   handshake fails after auth must reconnect with a fresh
///   timestamp (upstream clients randomise it within the window).
/// - The table lock is held during generation, so concurrent
///   connections cannot stampede duplicate builds, and concurrent
///   submissions of the same auth block yield exactly one success.
struct LegacyAuthValidator {
    /// (primary UUID, alter chain incl. primary) per legacy user,
    /// computed once at construction. Empty when the user set is
    /// over the per-validator entry cap: chains are not built at
    /// all then, so a huge configured user set cannot allocate
    /// chain memory before the capacity check runs.
    chains: Vec<([u8; 16], Vec<[u8; 16]>)>,
    total_ids: usize,
    max_entries: usize,
    /// Full window-table size this validator must reserve from the
    /// shared budget before generating (`total_ids * 241`).
    needed_entries: usize,
    consumed: Arc<ConsumedAuths>,
    /// Shared cross-validator entry budget; `None` only for
    /// standalone test validators.
    budget: Option<Arc<AuthTableBudget>>,
    /// Held reservation against `budget`. `None` while the budget
    /// cannot cover this user set: identification then fails closed
    /// and retries the reservation on each connection.
    reservation: Mutex<Option<BudgetReservation>>,
    inner: Mutex<LegacyAuthInner>,
}

#[derive(Default)]
struct LegacyAuthInner {
    /// auth block -> (primary UUID, auth timestamp)
    table: HashMap<[u8; 16], ([u8; 16], u64)>,
    /// Highest timestamp generated into `table` so far.
    covered_until: Option<u64>,
    last_prune_now: u64,
    /// Total HMAC-MD5 computations spent generating the table.
    hmac_computed: u64,
    warned_over_capacity: bool,
    warned_over_budget: bool,
}

impl LegacyAuthValidator {
    /// Standalone validator with its own consumed registry and no
    /// shared budget (tests).
    #[cfg(test)]
    fn new(users: &[([u8; 16], u32)], max_entries: usize) -> Self {
        Self::with_consumed(
            users,
            max_entries,
            Arc::new(ConsumedAuths::new(MAX_CONSUMED_AUTHS)),
            None,
        )
    }

    fn with_consumed(
        users: &[([u8; 16], u32)],
        max_entries: usize,
        consumed: Arc<ConsumedAuths>,
        budget: Option<Arc<AuthTableBudget>>,
    ) -> Self {
        let total_ids: usize = users
            .iter()
            .filter(|(_, alter_id)| *alter_id > 0)
            .map(|(_, alter_id)| *alter_id as usize + 1)
            .sum();
        let needed_entries = needed_entries_for(users).unwrap_or(usize::MAX);
        // Over the per-validator cap: fail closed without building
        // chains (a huge user set must not allocate first and be
        // rejected afterwards).
        let chains: Vec<_> = if needed_entries > max_entries {
            Vec::new()
        } else {
            users
                .iter()
                .filter(|(_, alter_id)| *alter_id > 0)
                .map(|(uuid, alter_id)| (*uuid, alter_chain(uuid, *alter_id)))
                .collect()
        };
        let reservation = match &budget {
            Some(budget) if needed_entries <= max_entries => budget.try_reserve(needed_entries),
            _ => None,
        };
        Self {
            chains,
            total_ids,
            max_entries,
            needed_entries,
            consumed,
            budget,
            reservation: Mutex::new(reservation),
            inner: Mutex::new(LegacyAuthInner::default()),
        }
    }

    fn over_capacity(&self) -> bool {
        self.needed_entries > self.max_entries
    }

    /// Ensure this validator holds a budget reservation, retrying
    /// the shared budget if it could not be covered earlier (other
    /// validators may have been evicted/dropped since). Standalone
    /// validators without a budget always pass.
    fn ensure_budget(&self) -> bool {
        let Some(budget) = &self.budget else {
            return true;
        };
        let mut slot = self.reservation.lock().unwrap();
        if slot.is_some() {
            return true;
        }
        match budget.try_reserve(self.needed_entries) {
            Some(reservation) => {
                *slot = Some(reservation);
                true
            }
            None => false,
        }
    }

    fn has_reservation(&self) -> bool {
        self.budget.is_none() || self.reservation.lock().unwrap().is_some()
    }

    /// Generate table entries for timestamps `start..=end`.
    fn generate(&self, inner: &mut LegacyAuthInner, start: u64, end: u64) {
        for ts in start..=end {
            for (primary, chain) in &self.chains {
                for id in chain {
                    inner
                        .table
                        .entry(legacy_auth(id, ts))
                        .or_insert((*primary, ts));
                    inner.hmac_computed += 1;
                }
            }
        }
    }

    fn identify_at(&self, auth: &[u8; 16], now: u64) -> Option<([u8; 16], u64)> {
        if self.over_capacity() {
            let mut inner = self.inner.lock().unwrap();
            if !inner.warned_over_capacity {
                inner.warned_over_capacity = true;
                tracing::warn!(
                    total_ids = self.total_ids,
                    max_entries = self.max_entries,
                    "vmess legacy: auth table would exceed capacity cap, rejecting legacy auth (reduce users/alter_id)"
                );
            }
            return None;
        }
        if self.chains.is_empty() {
            return None;
        }
        // Cross-validator budget (VMESS-RSS-01): never generate a
        // table the shared budget cannot cover. Fail closed; the
        // reservation is retried on every connection, so the user
        // set recovers once other validators are evicted/dropped.
        // Consumed-auth state is unaffected either way.
        if !self.ensure_budget() {
            let mut inner = self.inner.lock().unwrap();
            if !inner.warned_over_budget {
                inner.warned_over_budget = true;
                tracing::warn!(
                    needed_entries = self.needed_entries,
                    "vmess legacy: shared auth-table budget exhausted, rejecting legacy auth (fail closed)"
                );
            }
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.warned_over_budget = false;
        let window_start = now.saturating_sub(AUTH_WINDOW_SECS);
        let window_end = now.saturating_add(AUTH_WINDOW_SECS);
        // Expire out-of-window entries at most once per second, so a
        // connection flood within one second never rescans the table.
        if now > inner.last_prune_now {
            inner.last_prune_now = now;
            inner.table.retain(|_, (_, ts)| *ts >= window_start);
        }
        match inner.covered_until {
            // First use, or idle so long the whole covered range has
            // expired: build exactly the current window (bounded,
            // independent of how long the idle gap was).
            None => {
                self.generate(&mut inner, window_start, window_end);
                inner.covered_until = Some(window_end);
            }
            Some(covered) if covered < window_start => {
                inner.table.clear();
                self.generate(&mut inner, window_start, window_end);
                inner.covered_until = Some(window_end);
            }
            // Incremental extension: one timestamp slice per second
            // of elapsed wall time, regardless of connection count.
            Some(covered) if covered < window_end => {
                self.generate(&mut inner, covered + 1, window_end);
                inner.covered_until = Some(window_end);
            }
            Some(_) => {}
        }
        debug_assert!(inner.table.len() <= self.max_entries);
        let (primary, ts) = *inner.table.get(auth)?;
        if ts < window_start {
            // Expired (clock moved past it): drop and reject.
            inner.table.remove(auth);
            return None;
        }
        if ts > window_end {
            // Clock stepped backwards after generation: not yet
            // valid, keep the entry for when it enters the window.
            return None;
        }
        // Consume: single-use. The shared registry is the authority
        // (it survives validator eviction and spans user sets); the
        // table removal is just the local fast path. Lock order is
        // always table -> registry, and the registry check-and-insert
        // is atomic, so concurrent submissions of the same block —
        // even via different validators — yield exactly one success.
        inner.table.remove(auth);
        if !self.consumed.try_consume(auth, ts, now) {
            return None;
        }
        Some((primary, ts))
    }

    #[cfg(test)]
    fn hmac_computed(&self) -> u64 {
        self.inner.lock().unwrap().hmac_computed
    }

    #[cfg(test)]
    fn table_len(&self) -> usize {
        self.inner.lock().unwrap().table.len()
    }
}

/// Validators cached per exact legacy user set, LRU-evicted. Every
/// cached validator shares the one process-global consumed registry,
/// so eviction (table rebuild) never resurrects a consumed block.
type ValidatorCacheEntries = Vec<(Vec<([u8; 16], u32)>, Arc<LegacyAuthValidator>)>;
type ValidatorCache = Mutex<ValidatorCacheEntries>;

fn global_consumed() -> Arc<ConsumedAuths> {
    static CONSUMED: OnceLock<Arc<ConsumedAuths>> = OnceLock::new();
    CONSUMED
        .get_or_init(|| Arc::new(ConsumedAuths::new(MAX_CONSUMED_AUTHS)))
        .clone()
}

fn global_budget() -> Arc<AuthTableBudget> {
    static BUDGET: OnceLock<Arc<AuthTableBudget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(AuthTableBudget::new(MAX_TOTAL_LEGACY_AUTH_ENTRIES)))
        .clone()
}

/// Evict LRU cached validators (oldest first, skipping index `keep`)
/// until `budget` can cover `needed` entries. Only evicts when the
/// evictions can actually make room: a validator still referenced
/// by an in-flight connection keeps its reservation until dropped,
/// so its entries are not counted as releasable, and a doomed
/// request never destroys other user sets' tables for nothing.
/// Eviction drops only the precomputed table — consumed-auth state
/// lives in the shared registry and is never evicted.
fn evict_for_budget(
    cache: &mut ValidatorCacheEntries,
    budget: &AuthTableBudget,
    needed: usize,
    mut keep: Option<usize>,
) {
    if needed > budget.max_entries || budget.available() >= needed {
        return;
    }
    let releasable: usize = cache
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != keep)
        .filter(|(_, (_, v))| Arc::strong_count(v) == 1 && v.has_reservation())
        .map(|(_, (_, v))| v.needed_entries)
        .sum();
    if budget.available() + releasable < needed {
        return;
    }
    let mut i = 0;
    while budget.available() < needed && i < cache.len() {
        if Some(i) == keep || Arc::strong_count(&cache[i].1) != 1 {
            i += 1;
            continue;
        }
        // Dropping the cache's Arc drops the validator (sole owner)
        // and releases its reservation.
        cache.remove(i);
        if let Some(k) = keep.as_mut() {
            if i < *k {
                *k -= 1;
            }
        }
    }
}

fn validator_for(users: &[([u8; 16], u32)]) -> Arc<LegacyAuthValidator> {
    static CACHE: OnceLock<ValidatorCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    let mut cache = cache.lock().unwrap();
    let budget = global_budget();
    if let Some(pos) = cache.iter().position(|(key, _)| key.as_slice() == users) {
        let entry = cache.remove(pos);
        let validator = entry.1.clone();
        cache.push(entry);
        // A cached validator that previously could not reserve
        // budget: evict other LRU tables so its retry in
        // identify_at can succeed instead of failing closed while
        // idle tables hold the budget.
        if !validator.has_reservation() && !validator.over_capacity() {
            let keep = cache.len() - 1;
            evict_for_budget(&mut cache, &budget, validator.needed_entries, Some(keep));
        }
        return validator;
    }
    // Make room for the new user set's table by evicting LRU
    // validators before constructing it (construction reserves).
    if let Some(needed) = needed_entries_for(users) {
        if needed <= MAX_LEGACY_AUTH_ENTRIES {
            evict_for_budget(&mut cache, &budget, needed, None);
        }
    }
    let validator = Arc::new(LegacyAuthValidator::with_consumed(
        users,
        MAX_LEGACY_AUTH_ENTRIES,
        global_consumed(),
        Some(budget),
    ));
    cache.push((users.to_vec(), validator.clone()));
    if cache.len() > MAX_CACHED_VALIDATORS {
        cache.remove(0);
    }
    validator
}

/// Identify which user a legacy auth block belongs to. Returns the
/// *primary* UUID (header key derives from it) and the auth timestamp.
/// None when not a legacy auth (caller falls back to AEAD / rejects).
/// A successful match consumes the auth block: resubmitting it
/// (replay) returns None.
pub fn identify_auth(users: &[([u8; 16], u32)], auth: &[u8; 16]) -> Option<([u8; 16], u64)> {
    identify_auth_at(users, auth, now_secs())
}

fn identify_auth_at(
    users: &[([u8; 16], u32)],
    auth: &[u8; 16],
    now: u64,
) -> Option<([u8; 16], u64)> {
    if users.iter().all(|(_, alter_id)| *alter_id == 0) {
        return None;
    }
    validator_for(users).identify_at(auth, now)
}

/// AES-128-CFB128 stream.
#[derive(Clone)]
pub struct Cfb {
    key: [u8; 16],
    feedback: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Cfb {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self {
            key,
            feedback: iv,
            keystream: [0; 16],
            pos: 16,
        }
    }
    fn next_byte(&mut self) -> u8 {
        if self.pos >= 16 {
            self.keystream = aes128_encrypt_block(&self.key, &self.feedback);
            self.pos = 0;
        }
        let b = self.keystream[self.pos];
        self.pos += 1;
        b
    }
    pub fn encrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let ks = self.next_byte();
            *byte ^= ks;
            let idx = (self.pos - 1) % 16;
            self.feedback[idx] = *byte;
        }
    }
    pub fn decrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let cipher = *byte;
            let ks = self.next_byte();
            *byte ^= ks;
            let idx = (self.pos - 1) % 16;
            self.feedback[idx] = cipher;
        }
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

// ----- SHAKE128 (chunk length masking), Keccak-f1600, rate 168 -----

pub struct Shake128 {
    state: [u64; 25],
    block: [u8; 168],
    block_pos: usize,
    squeezing: bool,
}

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

impl Shake128 {
    pub fn new(seed: &[u8]) -> Self {
        let mut s = Self {
            state: [0; 25],
            block: [0; 168],
            block_pos: 168,
            squeezing: false,
        };
        // Absorb seed (always <= 16 bytes here, single block).
        let mut rate_block = [0u8; 168];
        rate_block[..seed.len()].copy_from_slice(seed);
        rate_block[seed.len()] = 0x1f;
        rate_block[167] |= 0x80;
        for i in 0..21 {
            s.state[i] = u64::from_le_bytes(rate_block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        keccak_f1600(&mut s.state);
        s.squeezing = true;
        s
    }
    pub fn next_bytes(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.block_pos >= 168 {
                for i in 0..21 {
                    self.block[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
                }
                self.block_pos = 0;
            }
            *byte = self.block[self.block_pos];
            self.block_pos += 1;
            if self.block_pos >= 168 {
                keccak_f1600(&mut self.state);
            }
        }
    }
}

// ----- body framing -----

struct AeadBody {
    security: u8,
    key: Vec<u8>,
    iv: [u8; 16],
    counter: u16,
    mask: Shake128,
}

impl AeadBody {
    fn new(security: u8, key16: [u8; 16], iv: [u8; 16]) -> Self {
        let key = if security == SEC_CHACHA {
            let h1 = md5_of(&[&key16]);
            let h2 = md5_of(&[&h1]);
            let mut k = h1.to_vec();
            k.extend_from_slice(&h2);
            k
        } else {
            key16.to_vec()
        };
        Self {
            security,
            key,
            iv,
            counter: 0,
            mask: Shake128::new(&iv),
        }
    }
    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.counter.to_be_bytes());
        n[2..].copy_from_slice(&self.iv[2..12]);
        n
    }
    fn encrypt_chunk(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        let enc = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain)
        }
        .map_err(|e| anyhow!("vmess legacy body encrypt: {e}"))?;
        self.counter = self.counter.wrapping_add(1);
        let mut mask = [0u8; 2];
        self.mask.next_bytes(&mut mask);
        let len = (enc.len() as u16).to_be_bytes();
        let mut out = vec![len[0] ^ mask[0], len[1] ^ mask[1]];
        out.extend_from_slice(&enc);
        Ok(out)
    }
    fn decrypt_chunk(&mut self, len_bytes: [u8; 2], cipher: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        let plain = if self.security == SEC_CHACHA {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), cipher)
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), cipher)
        }
        .map_err(|_| anyhow!("vmess legacy body decrypt failed"))?;
        self.counter = self.counter.wrapping_add(1);
        let _ = len_bytes;
        Ok(plain)
    }
    fn unmask_len(&mut self, len_bytes: [u8; 2]) -> usize {
        let mut mask = [0u8; 2];
        self.mask.next_bytes(&mut mask);
        u16::from_be_bytes([len_bytes[0] ^ mask[0], len_bytes[1] ^ mask[1]]) as usize
    }
}

/// One direction of the legacy body. `resp` direction additionally
/// carries the 4-byte response header at the head of its CFB stream.
enum BodyDir {
    Cfb(Cfb),
    Raw,
    Aead(Box<AeadBody>),
}

pub struct LegacySession {
    security: u8,
    opt: u8,
    resp_header: u8,
    /// client->server direction state
    up: BodyDir,
    /// server->client direction state (CFB includes response header)
    down: BodyDir,
    down_cfb: Cfb,
}

impl LegacySession {
    fn new(security: u8, data_key: [u8; 16], data_iv: [u8; 16], resp_header: u8) -> Self {
        let resp_key = md5_of(&[&data_key]);
        let resp_iv = md5_of(&[&data_iv]);
        let up = match security {
            SEC_AES128CFB => BodyDir::Cfb(Cfb::new(data_key, data_iv)),
            SEC_AES128GCM | SEC_CHACHA => {
                BodyDir::Aead(Box::new(AeadBody::new(security, data_key, data_iv)))
            }
            _ => BodyDir::Raw,
        };
        let down = match security {
            SEC_AES128CFB => BodyDir::Cfb(Cfb::new(resp_key, resp_iv)),
            SEC_AES128GCM | SEC_CHACHA => {
                BodyDir::Aead(Box::new(AeadBody::new(security, resp_key, resp_iv)))
            }
            _ => BodyDir::Raw,
        };
        Self {
            security,
            opt: opt_of(security),
            resp_header,
            up,
            down,
            down_cfb: Cfb::new(resp_key, resp_iv),
        }
    }
}

/// Encode one chunk for a direction. For Raw, data passes through.
fn encode_chunk(dir: &mut BodyDir, data: &[u8]) -> Result<Vec<u8>> {
    match dir {
        BodyDir::Raw => Ok(data.to_vec()),
        BodyDir::Cfb(cfb) => {
            let mut frame = Vec::with_capacity(6 + data.len());
            frame.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
            frame.extend_from_slice(&fnv1a32(data).to_be_bytes());
            frame.extend_from_slice(data);
            cfb.encrypt(&mut frame);
            Ok(frame)
        }
        BodyDir::Aead(a) => a.encrypt_chunk(data),
    }
}

/// Read one chunk (or raw read) from a direction.
async fn read_chunk<R: AsyncReadExt + Unpin>(
    dir: &mut BodyDir,
    r: &mut R,
    raw_buf: &mut [u8],
) -> Result<Vec<u8>> {
    match dir {
        BodyDir::Raw => {
            let n = r.read(raw_buf).await?;
            Ok(raw_buf[..n].to_vec())
        }
        BodyDir::Cfb(cfb) => {
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            cfb.decrypt(&mut len_b);
            let len = u16::from_be_bytes(len_b) as usize;
            if len < 4 {
                return Err(anyhow!("vmess legacy chunk too short: {len}"));
            }
            let mut frame = vec![0u8; len];
            r.read_exact(&mut frame).await?;
            cfb.decrypt(&mut frame);
            let checksum = u32::from_be_bytes(frame[..4].try_into().unwrap());
            let data = frame[4..].to_vec();
            if fnv1a32(&data) != checksum {
                return Err(anyhow!("vmess legacy chunk checksum mismatch"));
            }
            Ok(data)
        }
        BodyDir::Aead(a) => {
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = a.unmask_len(len_b);
            if len < 16 {
                return Err(anyhow!("vmess legacy aead chunk too short: {len}"));
            }
            let mut cipher = vec![0u8; len];
            r.read_exact(&mut cipher).await?;
            a.decrypt_chunk(len_b, &cipher)
        }
    }
}

/// Client handshake over an already-connected (TLS/transport-wrapped)
/// stream. Returns the raw proxied stream (response header stripped).
pub async fn client_handshake(
    mut wire: BoxStream,
    uuid: &[u8; 16],
    alter_id: u32,
    security: u8,
    dest: &Addr,
    cmd: u8,
) -> Result<(BoxStream, LegacyUdpParts)> {
    if alter_id == 0 {
        return Err(anyhow!("vmess legacy handshake requires alter_id > 0"));
    }
    // sing-vmess authenticates with AlterId(uuid) once; header key from
    // the primary UUID (capture-verified).
    let auth_id = alter_chain(uuid, 1)[1];
    // Random timestamp within ±30s (upstream behaviour): the auth is a
    // deterministic HMAC of (id, ts), so exact-now timestamps collide
    // across rapid reconnects and trip the server replay cache.
    let ts = (now_secs() as i64 + rand::thread_rng().gen_range(-30..=30)) as u64;
    let auth = legacy_auth(&auth_id, ts);

    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data_iv);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data_key);
    let resp_header = rand::random::<u8>();
    let pad_len = (rand::random::<u8>() % 16) as usize;

    let mut header = vec![1u8];
    header.extend_from_slice(&data_iv);
    header.extend_from_slice(&data_key);
    header.push(resp_header);
    header.push(opt_of(security));
    header.push(((pad_len as u8) << 4) | (security & 0x0f));
    header.push(0);
    header.push(cmd);
    header.extend_from_slice(&dest.port().to_be_bytes());
    match dest {
        Addr::Socket(SocketAddr::V4(a)) => {
            header.push(1);
            header.extend_from_slice(&a.ip().octets());
        }
        Addr::Domain(h, _) => {
            if h.len() > 255 {
                return Err(anyhow!("vmess domain too long"));
            }
            header.push(2);
            header.push(h.len() as u8);
            header.extend_from_slice(h.as_bytes());
        }
        Addr::Socket(SocketAddr::V6(a)) => {
            header.push(3);
            header.extend_from_slice(&a.ip().octets());
        }
    }
    let mut pad = vec![0u8; pad_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pad);
    header.extend_from_slice(&pad);
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    let tsb = ts.to_be_bytes();
    let header_iv = md5_of(&[&tsb, &tsb, &tsb, &tsb]);
    let mut header_enc = header.clone();
    Cfb::new(cmd_key(uuid), header_iv).encrypt(&mut header_enc);

    wire.write_all(&auth).await?;
    wire.write_all(&header_enc).await?;
    wire.flush().await?;

    let session = LegacySession::new(security, data_key, data_iv, resp_header);
    if cmd == 2 {
        return Ok((
            Box::pin(tokio::io::empty()) as BoxStream,
            LegacyUdpParts {
                session: Some((wire, session)),
            },
        ));
    }
    let (stream, udp) = legacy_bridge(wire, session, true);
    Ok((stream, udp))
}

pub struct LegacyUdpParts {
    pub session: Option<(BoxStream, LegacySession)>,
}

fn legacy_bridge(
    wire: BoxStream,
    mut session: LegacySession,
    is_client: bool,
) -> (BoxStream, LegacyUdpParts) {
    let stream = bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        // Direction this side writes to the wire / reads from the wire.
        let mut write_dir = if is_client {
            std::mem::replace(&mut session.up, BodyDir::Raw)
        } else {
            std::mem::replace(&mut session.down, BodyDir::Raw)
        };
        let mut read_dir = if is_client {
            std::mem::replace(&mut session.down, BodyDir::Raw)
        } else {
            std::mem::replace(&mut session.up, BodyDir::Raw)
        };
        let mut down_cfb = session.down_cfb.clone();
        let security = session.security;
        let opt = session.opt;
        let resp_header = session.resp_header;
        let mut down_cfb_up = down_cfb.clone();
        let up = tokio::spawn(async move {
            if !is_client {
                // Response header first, CFB(md5 key/iv). For security 1
                // this advances the same CFB stream the chunks use.
                let mut resp = vec![resp_header, opt, 0, 0];
                if security == SEC_AES128CFB {
                    if let BodyDir::Cfb(cfb) = &mut write_dir {
                        cfb.encrypt(&mut resp);
                    }
                } else {
                    down_cfb_up.encrypt(&mut resp);
                }
                if wire_w.write_all(&resp).await.is_err() {
                    return;
                }
                let _ = wire_w.flush().await;
            }
            let mut buf = vec![0u8; 8192];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = match encode_chunk(&mut write_dir, &buf[..n]) {
                            Ok(f) => f,
                            Err(_) => break,
                        };
                        if wire_w.write_all(&frame).await.is_err() || wire_w.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        let _up = crate::transport::AbortOnDrop(up);
        if is_client {
            let mut resp = [0u8; 4];
            if wire_r.read_exact(&mut resp).await.is_err() {
                return;
            }
            if security == SEC_AES128CFB {
                if let BodyDir::Cfb(cfb) = &mut read_dir {
                    cfb.decrypt(&mut resp);
                }
            } else {
                down_cfb.decrypt(&mut resp);
            }
            if resp[0] != resp_header {
                tracing::debug!("vmess legacy: response header mismatch");
                return;
            }
        }
        let mut raw_buf = vec![0u8; 8192];
        while let Ok(data) = read_chunk(&mut read_dir, &mut wire_r, &mut raw_buf).await {
            if data.is_empty() {
                break;
            }
            if far_w.write_all(&data).await.is_err() {
                break;
            }
            let _ = far_w.flush().await;
        }
        let _ = far_w.shutdown().await;
    });
    (stream, LegacyUdpParts { session: None })
}

/// UDP session over the legacy chunk stream: one chunk per datagram
/// (securities 1/3/4). Security 5 is raw (see module docs).
pub struct LegacyUdpSession {
    dest: Addr,
    // Reader and writer locks are separate: recv() blocks holding the
    // reader lock, send() must still proceed (single-lock version
    // deadlocked any send-after-recv-started pattern).
    reader: tokio::sync::Mutex<LegacyUdpReader>,
    writer: tokio::sync::Mutex<LegacyUdpWriter>,
}

struct LegacyUdpReader {
    wire_r: tokio::io::ReadHalf<BoxStream>,
    down: BodyDir,
    down_cfb: Cfb,
    security: u8,
    resp_header: u8,
    resp_stripped: bool,
}

struct LegacyUdpWriter {
    wire_w: tokio::io::WriteHalf<BoxStream>,
    up: BodyDir,
}

impl LegacyUdpSession {
    pub fn from_parts(parts: LegacyUdpParts, dest: Addr) -> Result<Self> {
        let (wire, mut session) = parts
            .session
            .ok_or_else(|| anyhow!("vmess legacy udp: missing session parts"))?;
        let (wire_r, wire_w) = tokio::io::split(wire);
        Ok(Self {
            dest,
            reader: tokio::sync::Mutex::new(LegacyUdpReader {
                wire_r,
                down: std::mem::replace(&mut session.down, BodyDir::Raw),
                down_cfb: session.down_cfb.clone(),
                security: session.security,
                resp_header: session.resp_header,
                resp_stripped: false,
            }),
            writer: tokio::sync::Mutex::new(LegacyUdpWriter {
                wire_w,
                up: std::mem::replace(&mut session.up, BodyDir::Raw),
            }),
        })
    }
}

#[async_trait]
impl UdpSession for LegacyUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if dest != &self.dest {
            return Err(anyhow!(
                "vmess legacy udp: fixed target session, dest mismatch"
            ));
        }
        if data.len() > 65519 {
            return Err(anyhow!("vmess legacy udp: packet too large"));
        }
        let mut g = self.writer.lock().await;
        let frame = encode_chunk(&mut g.up, data)?;
        g.wire_w.write_all(&frame).await?;
        g.wire_w.flush().await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut g = self.reader.lock().await;
        if !g.resp_stripped {
            g.resp_stripped = true;
            let mut resp = [0u8; 4];
            g.wire_r.read_exact(&mut resp).await?;
            if g.security == SEC_AES128CFB {
                if let BodyDir::Cfb(cfb) = &mut g.down {
                    cfb.decrypt(&mut resp);
                }
            } else {
                g.down_cfb.decrypt(&mut resp);
            }
            if resp[0] != g.resp_header {
                return Err(anyhow!("vmess legacy udp: response header mismatch"));
            }
        }
        let mut raw_buf = vec![0u8; 65535];
        let LegacyUdpReader { wire_r, down, .. } = &mut *g;
        let data = read_chunk(down, wire_r, &mut raw_buf).await?;
        Ok((self.dest.clone(), data))
    }
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

pub struct LegacyRequest {
    pub dest: Addr,
    pub cmd: u8,
    pub stream: BoxStream,
    pub udp_parts: Option<(BoxStream, LegacySession)>,
}

/// Handle a connection whose first 16 bytes matched a legacy auth.
/// `uuid` is the primary UUID, `ts` the auth timestamp.
pub async fn server_handshake(
    mut wire: BoxStream,
    uuid: [u8; 16],
    ts: u64,
) -> Result<LegacyRequest> {
    let tsb = ts.to_be_bytes();
    let header_iv = md5_of(&[&tsb, &tsb, &tsb, &tsb]);
    let mut cfb = Cfb::new(cmd_key(&uuid), header_iv);
    let mut head = vec![0u8; 41];
    wire.read_exact(&mut head).await?;
    cfb.decrypt(&mut head);
    if head[0] != 1 {
        return Err(anyhow!("vmess legacy bad header version {}", head[0]));
    }
    let mut data_iv = [0u8; 16];
    let mut data_key = [0u8; 16];
    data_iv.copy_from_slice(&head[1..17]);
    data_key.copy_from_slice(&head[17..33]);
    let resp_header = head[33];
    let opt = head[34];
    let pad_len = (head[35] >> 4) as usize;
    let security = head[35] & 0x0f;
    let expected_opt = opt_of(security);
    if !matches!(
        security,
        SEC_AES128CFB | SEC_AES128GCM | SEC_CHACHA | SEC_NONE
    ) {
        return Err(anyhow!(
            "vmess legacy security {security} unsupported (1/3/4/5 only)"
        ));
    }
    if opt != expected_opt {
        return Err(anyhow!(
            "vmess legacy opt 0x{opt:02x} unsupported for security {security} (expected 0x{expected_opt:02x}; chunk masking/global padding/authenticated length not implemented)"
        ));
    }
    let cmd = head[37];
    if cmd != 1 && cmd != 2 {
        return Err(anyhow!("vmess legacy cmd {cmd} unsupported (TCP=1/UDP=2)"));
    }
    let port = u16::from_be_bytes([head[38], head[39]]);
    let atyp = head[40];
    let addr_len = match atyp {
        1 => 4,
        3 => 16,
        2 => {
            let mut len_b = [0u8; 1];
            wire.read_exact(&mut len_b).await?;
            cfb.decrypt(&mut len_b);
            head.extend_from_slice(&len_b);
            len_b[0] as usize
        }
        _ => return Err(anyhow!("vmess legacy bad atyp {atyp}")),
    };
    let rest_len = addr_len + pad_len + 4;
    let mut rest = vec![0u8; rest_len];
    wire.read_exact(&mut rest).await?;
    cfb.decrypt(&mut rest);
    let addr_bytes = &rest[..addr_len];
    let dest = match atyp {
        1 => Addr::Socket(SocketAddr::from((
            [addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]],
            port,
        ))),
        3 => {
            let octets: [u8; 16] = addr_bytes.try_into().unwrap();
            Addr::Socket(SocketAddr::from((octets, port)))
        }
        _ => Addr::Domain(String::from_utf8(addr_bytes.to_vec())?, port),
    };
    let mut full = head.clone();
    full.extend_from_slice(&rest);
    let checksum = u32::from_be_bytes(full[full.len() - 4..].try_into().unwrap());
    if fnv1a32(&full[..full.len() - 4]) != checksum {
        return Err(anyhow!("vmess legacy header checksum mismatch"));
    }
    let session = LegacySession::new(security, data_key, data_iv, resp_header);
    if cmd == 2 {
        return Ok(LegacyRequest {
            dest,
            cmd,
            stream: Box::pin(tokio::io::empty()) as BoxStream,
            udp_parts: Some((wire, session)),
        });
    }
    let (stream, _udp) = legacy_bridge(wire, session, false);
    Ok(LegacyRequest {
        dest,
        cmd,
        stream,
        udp_parts: None,
    })
}

/// Server UDP forwarding for legacy cmd=2: one chunk per datagram.
pub async fn serve_udp(
    req: LegacyRequest,
    inbound_tag: &str,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    let _udp_permit = crate::relay::try_acquire_udp_session()
        .ok_or_else(|| anyhow!("global UDP session quota exceeded"))?;
    let (outbound, final_dest, dial_ctx) =
        router.route_with_ctx(inbound_tag, &req.dest, "udp").await?;
    let upstream: Arc<dyn UdpSession> = Arc::from(
        crate::core::dial_udp_routed(&outbound, &req.dest, &final_dest, &dial_ctx).await?,
    );
    crate::relay::release_pending();
    let (wire, mut session) = req
        .udp_parts
        .ok_or_else(|| anyhow!("vmess legacy udp: missing session parts"))?;
    let (mut wire_r, mut wire_w) = tokio::io::split(wire);
    let security = session.security;
    let opt = session.opt;
    let resp_header = session.resp_header;
    let mut down_dir = std::mem::replace(&mut session.down, BodyDir::Raw);
    let mut up_dir = std::mem::replace(&mut session.up, BodyDir::Raw);
    let mut down_cfb = session.down_cfb;
    let up = upstream.clone();
    let down = tokio::spawn(async move {
        let mut resp = vec![resp_header, opt, 0, 0];
        if security == SEC_AES128CFB {
            if let BodyDir::Cfb(cfb) = &mut down_dir {
                cfb.encrypt(&mut resp);
            }
        } else {
            down_cfb.encrypt(&mut resp);
        }
        if wire_w.write_all(&resp).await.is_err() {
            return;
        }
        let _ = wire_w.flush().await;
        while let Ok((_from, data)) = up.recv().await {
            if data.len() > 65519 {
                continue;
            }
            let frame = match encode_chunk(&mut down_dir, &data) {
                Ok(f) => f,
                Err(_) => break,
            };
            if wire_w.write_all(&frame).await.is_err() || wire_w.flush().await.is_err() {
                break;
            }
        }
    });
    let mut raw_buf = vec![0u8; 65535];
    while let Ok(data) = read_chunk(&mut up_dir, &mut wire_r, &mut raw_buf).await {
        if data.is_empty() {
            break;
        }
        if upstream.send(&req.dest, &data).await.is_err() {
            break;
        }
    }
    down.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn alter_chain_and_auth_identify() {
        let uuid = [7u8; 16];
        let chain = alter_chain(&uuid, 4);
        assert_eq!(chain.len(), 5);
        assert_eq!(chain[0], uuid);
        assert_eq!(chain[1], md5_of(&[&uuid, ALTER_SALT]));
        assert_ne!(chain[1], cmd_key(&uuid));
        let auth = legacy_auth(&chain[3], now_secs());
        let (primary, _ts) = identify_auth(&[(uuid, 4)], &auth).unwrap();
        assert_eq!(primary, uuid);
        assert!(identify_auth(&[(uuid, 0)], &auth).is_none());
        let stale = legacy_auth(&chain[1], now_secs() - 3600);
        assert!(identify_auth(&[(uuid, 4)], &stale).is_none());
    }

    #[test]
    fn legacy_auth_replay_rejected() {
        let uuid = [21u8; 16];
        let v = LegacyAuthValidator::new(&[(uuid, 4)], MAX_LEGACY_AUTH_ENTRIES);
        let now = 1_800_000_000u64;
        let auth = legacy_auth(&alter_chain(&uuid, 4)[1], now);
        assert_eq!(v.identify_at(&auth, now), Some((uuid, now)));
        // Immediate replay fails.
        assert_eq!(v.identify_at(&auth, now), None);
        // Replay after incremental window extension still fails:
        // consumed entries are never regenerated.
        assert_eq!(v.identify_at(&auth, now + 60), None);
        // A fresh auth at the advanced time still succeeds.
        let fresh = legacy_auth(&alter_chain(&uuid, 4)[1], now + 60);
        assert_eq!(v.identify_at(&fresh, now + 60), Some((uuid, now + 60)));
    }

    #[test]
    fn legacy_auth_concurrent_replay_single_success() {
        let uuid = [22u8; 16];
        let v = Arc::new(LegacyAuthValidator::new(
            &[(uuid, 4)],
            MAX_LEGACY_AUTH_ENTRIES,
        ));
        let now = 1_800_000_000u64;
        let auth = legacy_auth(&alter_chain(&uuid, 4)[2], now);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let v = v.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    v.identify_at(&auth, now)
                })
            })
            .collect();
        let successes = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .count();
        assert_eq!(successes, 1);
    }

    /// VMESS-01 residual: with >=5 distinct legacy user sets the
    /// validator LRU (cap 4) evicts the first validator; replaying
    /// its consumed auth block inside the 120s window must still
    /// fail because consumed state is process-global, not per
    /// validator. Uses wall-clock now so the global registry's
    /// pruning stays consistent with parallel tests.
    #[test]
    fn legacy_auth_replay_rejected_after_validator_eviction() {
        let now = now_secs();
        let uuid = [0x5au8; 16];
        let users = [(uuid, 4)];
        let auth = legacy_auth(&alter_chain(&uuid, 4)[1], now);
        assert_eq!(identify_auth_at(&users, &auth, now), Some((uuid, now)));
        // Churn well past the LRU cap with other user sets so the
        // validator above is evicted and later rebuilt from scratch.
        for i in 0..(MAX_CACHED_VALIDATORS + 4) {
            let other = [0x60 + i as u8; 16];
            let _ = validator_for(&[(other, 4)]);
        }
        // Replay inside the window: still rejected after rebuild.
        assert_eq!(identify_auth_at(&users, &auth, now), None);
        // A fresh block for the same user still authenticates.
        let fresh = legacy_auth(&alter_chain(&uuid, 4)[2], now);
        assert_eq!(identify_auth_at(&users, &fresh, now), Some((uuid, now)));
        assert_eq!(identify_auth_at(&users, &fresh, now), None);
    }

    /// Same UUID present in two different user sets (two inbounds):
    /// concurrent submissions of one auth block via both validators
    /// yield exactly one success — the shared registry serialises
    /// check-and-insert across validators.
    #[test]
    fn legacy_auth_concurrent_replay_across_user_sets_single_success() {
        let uuid = [0x77u8; 16];
        let consumed = Arc::new(ConsumedAuths::new(MAX_CONSUMED_AUTHS));
        let validators = [
            Arc::new(LegacyAuthValidator::with_consumed(
                &[(uuid, 4)],
                MAX_LEGACY_AUTH_ENTRIES,
                consumed.clone(),
                None,
            )),
            Arc::new(LegacyAuthValidator::with_consumed(
                &[(uuid, 4), ([0x78u8; 16], 4)],
                MAX_LEGACY_AUTH_ENTRIES,
                consumed,
                None,
            )),
        ];
        let now = 1_800_000_000u64;
        let auth = legacy_auth(&alter_chain(&uuid, 4)[1], now);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let v = validators[i % 2].clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    v.identify_at(&auth, now)
                })
            })
            .collect();
        let successes = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .count();
        assert_eq!(successes, 1);
    }

    #[test]
    fn consumed_registry_full_fails_closed_and_expires() {
        let registry = ConsumedAuths::new(2);
        let now = 1_800_000_000u64;
        assert!(registry.try_consume(&[1u8; 16], now, now));
        assert!(registry.try_consume(&[2u8; 16], now, now));
        // Replay of a remembered block fails.
        assert!(!registry.try_consume(&[1u8; 16], now, now));
        // Full of unexpired entries: a new block fails closed
        // instead of evicting an unexpired entry.
        assert!(!registry.try_consume(&[3u8; 16], now, now));
        // After the window passes, entries expire and new blocks pass.
        let later = now + AUTH_WINDOW_SECS + 1;
        assert!(registry.try_consume(&[3u8; 16], later, later));
    }

    #[test]
    fn legacy_auth_window_expiry() {
        let uuid = [23u8; 16];
        let v = LegacyAuthValidator::new(&[(uuid, 4)], MAX_LEGACY_AUTH_ENTRIES);
        let now = 1_800_000_000u64;
        let id = alter_chain(&uuid, 4)[1];
        assert_eq!(
            v.identify_at(&legacy_auth(&id, now - AUTH_WINDOW_SECS), now),
            Some((uuid, now - AUTH_WINDOW_SECS))
        );
        assert_eq!(
            v.identify_at(&legacy_auth(&id, now + AUTH_WINDOW_SECS), now),
            Some((uuid, now + AUTH_WINDOW_SECS))
        );
        assert_eq!(
            v.identify_at(&legacy_auth(&id, now - AUTH_WINDOW_SECS - 1), now),
            None
        );
        assert_eq!(
            v.identify_at(&legacy_auth(&id, now + AUTH_WINDOW_SECS + 1), now),
            None
        );
    }

    #[test]
    fn legacy_auth_capacity_cap_fail_closed() {
        let uuid = [24u8; 16];
        // 5 ids x 241 timestamps = 1205 entries needed > cap of 100.
        let v = LegacyAuthValidator::new(&[(uuid, 4)], 100);
        let now = 1_800_000_000u64;
        let auth = legacy_auth(&alter_chain(&uuid, 4)[1], now);
        assert_eq!(v.identify_at(&auth, now), None);
        assert!(v.table_len() <= 100);
        assert_eq!(v.hmac_computed(), 0);
        // Over-cap user sets do not even build alter chains.
        assert!(v.chains.is_empty());
    }

    /// VMESS-RSS-01: the entry budget is shared across validators.
    /// A second user set that cannot be covered fails closed (no
    /// table generated), recovers once the first validator is
    /// dropped, and a block consumed under the first set stays
    /// replay-rejected under the second (consumed state is never
    /// evicted to satisfy the budget).
    #[test]
    fn legacy_auth_shared_budget_fail_closed_and_recovers() {
        let uuid = [0x31u8; 16];
        let other = [0x32u8; 16];
        let now = 1_800_000_000u64;
        // v1 needs 5*241=1205, v2 needs 10*241=2410; budget fits
        // either alone but not both.
        let budget = Arc::new(AuthTableBudget::new(2410));
        let consumed = Arc::new(ConsumedAuths::new(MAX_CONSUMED_AUTHS));
        let v1 = LegacyAuthValidator::with_consumed(
            &[(uuid, 4)],
            MAX_LEGACY_AUTH_ENTRIES,
            consumed.clone(),
            Some(budget.clone()),
        );
        assert_eq!(budget.used(), 1205);
        let auth = legacy_auth(&alter_chain(&uuid, 4)[1], now);
        assert_eq!(v1.identify_at(&auth, now), Some((uuid, now)));

        let v2 = LegacyAuthValidator::with_consumed(
            &[(uuid, 4), (other, 4)],
            MAX_LEGACY_AUTH_ENTRIES,
            consumed,
            Some(budget.clone()),
        );
        assert!(!v2.has_reservation());
        let fresh = legacy_auth(&alter_chain(&uuid, 4)[2], now);
        // Budget exhausted: fail closed, no table generated.
        assert_eq!(v2.identify_at(&fresh, now), None);
        assert_eq!(v2.table_len(), 0);
        assert_eq!(v2.hmac_computed(), 0);
        assert_eq!(budget.used(), 1205);

        // Dropping v1 releases its reservation; v2's next identify
        // reserves and succeeds.
        drop(v1);
        assert_eq!(budget.used(), 0);
        assert_eq!(v2.identify_at(&fresh, now), Some((uuid, now)));
        assert_eq!(budget.used(), 2410);
        // The block consumed under v1 is still replay-rejected.
        assert_eq!(v2.identify_at(&auth, now), None);
        // And the fresh block cannot be replayed either.
        assert_eq!(v2.identify_at(&fresh, now), None);
    }

    /// Eviction for budget: LRU tables are dropped to make room,
    /// but a validator referenced by an in-flight connection keeps
    /// its reservation, and a request that still cannot fit does
    /// not destroy other tables.
    #[test]
    fn evict_for_budget_releases_lru_but_not_in_flight() {
        let now = 1_800_000_000u64;
        let budget = Arc::new(AuthTableBudget::new(2410));
        let consumed = Arc::new(ConsumedAuths::new(MAX_CONSUMED_AUTHS));
        let mk = |uuid: [u8; 16]| {
            Arc::new(LegacyAuthValidator::with_consumed(
                &[(uuid, 4)],
                MAX_LEGACY_AUTH_ENTRIES,
                consumed.clone(),
                Some(budget.clone()),
            ))
        };
        // Two validators fill the budget (1205 each).
        let mut cache: ValidatorCacheEntries = vec![
            (vec![([0x41u8; 16], 4)], mk([0x41u8; 16])),
            (vec![([0x42u8; 16], 4)], mk([0x42u8; 16])),
        ];
        assert_eq!(budget.used(), 2410);
        // A third set needing 1205 evicts the LRU validator.
        evict_for_budget(&mut cache, &budget, 1205, None);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache[0].0, vec![([0x42u8; 16], 4)]);
        assert_eq!(budget.used(), 1205);

        // In-flight reference: eviction cannot release it, so a
        // request that cannot fit leaves the cache untouched.
        let in_flight = cache[0].1.clone();
        let v3 = mk([0x43u8; 16]); // reserves the freed 1205
        cache.push((vec![([0x43u8; 16], 4)], v3));
        assert_eq!(budget.used(), 2410);
        evict_for_budget(&mut cache, &budget, 2410, None);
        assert_eq!(cache.len(), 2, "doomed eviction must not destroy tables");
        assert_eq!(budget.used(), 2410);
        // The in-flight validator still authenticates.
        let auth = legacy_auth(&alter_chain(&[0x42u8; 16], 4)[1], now);
        assert_eq!(in_flight.identify_at(&auth, now), Some(([0x42u8; 16], now)));
        // Once the in-flight reference is gone, eviction works.
        drop(in_flight);
        evict_for_budget(&mut cache, &budget, 2410, None);
        assert!(cache.is_empty());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn legacy_auth_miss_cost_bounded_alter1024() {
        let uuid = [42u8; 16];
        let v = LegacyAuthValidator::new(&[(uuid, 1024)], MAX_LEGACY_AUTH_ENTRIES);
        let now = 1_800_000_000u64;
        let miss = [0xabu8; 16];
        // Initial build: 1025 ids x 241 timestamps, once.
        assert_eq!(v.identify_at(&miss, now), None);
        assert_eq!(v.hmac_computed(), 1025 * 241);
        assert_eq!(v.hmac_computed(), 247_025);
        // Connection flood at the same instant: zero extra HMACs.
        for _ in 0..1000 {
            assert_eq!(v.identify_at(&miss, now), None);
        }
        assert_eq!(v.hmac_computed(), 247_025);
        // One second later: exactly one timestamp slice (1025 HMACs),
        // regardless of how many connections arrived meanwhile.
        assert_eq!(v.identify_at(&miss, now + 1), None);
        assert_eq!(v.hmac_computed(), 247_025 + 1025);
        // Ten more seconds: exactly ten slices.
        assert_eq!(v.identify_at(&miss, now + 11), None);
        assert_eq!(v.hmac_computed(), 247_025 + 11 * 1025);
        // Deepest alter ID still authenticates, then cannot replay.
        let auth = legacy_auth(&alter_chain(&uuid, 1024)[1024], now + 11);
        assert_eq!(v.identify_at(&auth, now + 11), Some((uuid, now + 11)));
        assert_eq!(v.identify_at(&auth, now + 11), None);
    }

    #[test]
    fn shake128_mask_vector() {
        // Capture-verified: shake128(data_iv) mask for the 2026-12-28
        // sing-box 1.14.11 VMess legacy aes-128-gcm capture.
        let iv: [u8; 16] = [
            0xba, 0x47, 0x27, 0xcd, 0x94, 0x18, 0x46, 0xda, 0x89, 0x80, 0x70, 0xbd, 0x73, 0x2c,
            0xf9, 0x63,
        ];
        let mut shake = Shake128::new(&iv);
        let mut out = [0u8; 4];
        shake.next_bytes(&mut out);
        assert_eq!(out, [0x45, 0xe1, 0x44, 0x00]);
    }

    #[test]
    fn cfb_roundtrip_partial_blocks() {
        let key = [3u8; 16];
        let iv = [9u8; 16];
        let plain = b"hello vmess legacy world, spanning blocks!!".to_vec();
        let mut enc = Cfb::new(key, iv);
        let mut cipher = plain.clone();
        enc.encrypt(&mut cipher[..5]);
        enc.encrypt(&mut cipher[5..]);
        let mut dec = Cfb::new(key, iv);
        let mut back = cipher.clone();
        dec.decrypt(&mut back[..7]);
        dec.decrypt(&mut back[7..]);
        assert_eq!(back, plain);
    }

    #[tokio::test]
    async fn legacy_tcp_loopback() {
        for (idx, security) in [SEC_AES128CFB, SEC_NONE, SEC_AES128GCM, SEC_CHACHA]
            .into_iter()
            .enumerate()
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            // Distinct UUID per iteration: auth blocks are single-use
            // and validators are cached globally per user set, so a
            // repeated (id, ts) pair across iterations would be
            // rejected as a replay.
            let uuid = [11 + idx as u8; 16];
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut auth = [0u8; 16];
                stream.read_exact(&mut auth).await.unwrap();
                let (primary, ts) = identify_auth(&[(uuid, 4)], &auth).unwrap();
                let mut req = server_handshake(Box::pin(stream), primary, ts)
                    .await
                    .unwrap();
                assert_eq!(req.cmd, 1);
                let mut buf = [0u8; 5];
                req.stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
                req.stream.write_all(b"world!").await.unwrap();
                req.stream.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            });
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let dest = Addr::Domain("example.com".into(), 443);
            let (mut c, _udp) = client_handshake(Box::pin(tcp), &uuid, 4, security, &dest, 1)
                .await
                .unwrap();
            c.write_all(b"hello").await.unwrap();
            c.flush().await.unwrap();
            let mut buf = [0u8; 6];
            tokio::time::timeout(std::time::Duration::from_secs(5), c.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf, b"world!", "security {security}");
        }
    }
}
