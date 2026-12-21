# Hermes Review — `singbox-rust` v0.2.0

- **Reviewer**: Hermes (final adjudicator)
- **Date**: 2026-12-17
- **Scope**: `SPEC.md`, `reports-v02/REPORT.md`, `reports-v02/VERIFY.md`, `README.md`, spot-check of `crates/singbox-config/src/{inbounds,outbounds,tls_transport,route,dns,srs,cursor,lib}.rs` and `bins/sing-box/src/{runner,rule_set_sync}.rs`.
- **Modifications made**: none to source or binaries; wrote this file only (`reports-v02/HERMES.md`) and ran probes from a scratch directory.
- **Verdict**: **SHIP WITH NOTES** — **P0: 0, P1: 0, P2: 3, P3: 4** (2 of the P3s are the already-open `VERIFY.md` P3-2/P3-3 items, re-confirmed).

The release is functionally sound for valid configs: 42/42 tests pass, all 4 release binaries and the release tarball verify against `SHA256SUMS`, the zero-silent-ignore gate (`load_raw` + zero-quarantine + zero-skipped-listener + zero-warning + `build_outbound` + `server::build` + `tsnet` gate) is wired into both `check` and `run`, and the `UNVERIFIED` scope in `README.md` / `REPORT.md` / `VERIFY.md` is materially honest. The three P2 items below are fail-open validation gaps (a missing ShadowTLS v2 inbound secret, an ECH+REALITY silent drop, and unbounded decoded-output amplification in the `.srs` decoder). None breaks a correct documented config, but they should be fixed before the next release because they contradict `SPEC.md` §4.2's zero-silent-ignore contract.

---

## 1. Severity Findings

### P0 — Critical Blockers
None.

### P1 — High-Severity Functional / Security Defects
None. (The same-family matcher `P1-1` from `VERIFY.md` is fixed: `collect_common_match_exprs` and `default_rule_field_groups` now emit `OR` within domain/port/source-port families and `AND` across families; regression tests pass.)

### P2 — Medium-Severity Defects

#### P2-1: ShadowTLS v2 inbound accepts a missing/empty `password` (server auth credential silently omitted)
- **Locations**: `crates/singbox-config/src/inbounds.rs:1520-1556` (`parse_shadowtls_inbound`), compared with `crates/singbox-config/src/outbounds.rs:2975-2982` (`parse_shadowtls` outbound).
- **Detail**: The outbound parser enforces `if version >= 2 && password.is_empty() -> missing_required_field`, but the inbound parser only validates `version` and `v3 users[]`; it never requires a non-empty `password` for `version: 2` (or v3 where `users[]` is absent). The empty string is then passed through to Concord (`shadow-tls.password` is simply omitted from the block), and Concord's `crates/config/src/listener/parse/shadow_tls.rs::checked` also only rejects empty v3 users, not empty v2 password. Result: `sing-box check` returns `ok: true`, and the server listens with an empty ShadowTLS password instead of failing as sing-box/SPEC require.
- **Verbatim probe** (`package/sing-box-v0.2.0-linux-amd64-glibc check --json`, shadowtls v2 inbound → detour `inner` shadowsocks, handshake set, no `password`):
  ```text
  === stls_v2_nopass.json ===
  {"ok":true,"errors":[]}
  rc=0
  === stls_v2_out_nopass.json ===
  {"ok":false,"errors":[{"path":"$.outbounds[0].password","code":"missing_required_field","message":"shadowtls v2 requires non-empty password"}]}
  rc=1
  ```
- **Fix**: In `parse_shadowtls_inbound`, require non-empty `password` when `version == 2` (mirroring the outbound check; keep v3 `users[]` rule). Return `missing_required_field` at `$.inbounds[i].password`.

#### P2-2: Server TLS ECH is silently dropped when REALITY is enabled
- **Locations**: `crates/singbox-config/src/tls_transport.rs:723-780` (parses `tls.ech` into `ParsedServerTls.ech_key`), `:783-919` (parses `tls.reality`), `:945-952` (`apply_server_tls_to_listener`).
- **Detail**: `apply_server_tls_to_listener` starts:
  ```rust
  if !tls.enabled { return; }
  if let Some(reality) = &tls.reality {
      dst.insert("reality-config".into(), Value::Object(reality.clone()));
      return;
  }
  ```
  If a TCP inbound (`vmess`/`vless`/`trojan`) sets both `tls.reality.enabled: true` and `tls.ech.enabled: true` with a non-empty `ech.key`, `parse_server_tls` accepts both, sets `out.ech_key`, then `apply_server_tls_to_listener` returns after emitting `reality-config` and never emits `ech-key`. No conflict or `engine_unsupported` is reported: an explicitly enabled security feature is silently discarded.
- **Verbatim probe** (`vmess` inbound, `tls.enabled: true`, `server_name`, `reality.enabled: true`, `ech.enabled: true` with key; no certificate because REALITY forbids cert/key):
  ```text
  === reality_ech.json ===
  {"ok":true,"errors":[]}
  rc=0
  ```
  This result also proves the drop mechanically: `reality_ech.json` has no certificate, and if `ech-key` had been emitted, Concord's `server_tls` (`crates/config/src/listener/parse.rs:465-486`, `if !ech_key.is_empty() { return skip("ech-key requires certificate"); }`) would have skipped the listener, tripping the zero-skipped-listener gate (`lib.rs:386-403`) and making `check` fail. It passes, so the ECH key was not emitted.
- **Fix**: Either reject `ech.enabled: true` + `reality.enabled: true` as `conflict` at `$.inbounds[i].tls.ech`, or carry both fields into Concord if the engine supports it; never drop an enabled field.

#### P2-3: Clean-room `.srs` decoder caps input size but not decoded output (memory amplification)
- **Locations**: `crates/singbox-config/src/srs.rs:124-176` (input size / zlib cap / rule loop), `:463-558` (`read_domain_trie` traversal), `:560-594` (`emit_reversed_domain`), `:597-645` (`read_ipset`), `:667-713` (range-to-CIDR splits).
- **Detail**: `parse_srs` bounds the compressed input (64 MiB) and inflated stream (256 MiB) and caps `rule_count` at 1,000,000 and trie nodes at 16M, but it never bounds the total number/bytes of decoded output strings. Two multiplicative blowups exist:
  1. **Domain trie (`0x02`)**: traversal emits a `String` for every terminal leaf along every prefix, and rebuilds the full path text per leaf (`emit_reversed_domain` copies and reverses `reversed` for every hit). A chain trie with `n` single-byte labels and all leaves set is only `O(n)` input bytes (labels + two bitmaps) but emits `n` strings of lengths `1..n` = `O(n^2)` bytes. For example `n=100,000` fits easily in ~225 KB of inflated data yet allocates ~5 GB of strings.
  2. **Binary IPSet (`0x05`/`0x06`)**: each inclusive `[from,to]` range is split into up to 32 IPv4 or 128 IPv6 CIDR strings. `range_count` is capped at 10,000,000 and a 10-byte range (length byte + 4-byte v4 endpoints) can expand to ~32 strings of ~18-20 bytes each (~50-60x amplification), so a ~100–256 MB body can allocate multi-GB `Vec<String>`s; IPv6 is similar (10-byte minimal IPv6 range is 34 bytes → 128 strings, still high amplification).
  This defeats the stated anti-zip-bomb budget in `SPEC.md` §5.8.2 ("max compressed read 64 MiB, max decompressed output 256 MiB to prevent zip bombs") because memory is allocated downstream of the inflate cap. Remote rule-sets (including plain `http://` URLs allowed by `validate_http_url`) are attacker-influenceable over the network.
- **Fix**: Add explicit decoded-output budgets (max total decoded strings/bytes, max emitted domains, max CIDR outputs) enforced in `read_domain_trie`/`read_ipset`/`parse_srs`, returning `invalid_value` when exceeded; optionally cap trie path length and total emitted domain bytes to a multiple of the inflated input.
- **Verification note**: Not triggered against a large payload here; this is a static bound check plus arithmetic on the cited code paths. Normal fixtures (`T5`, `T10a`, `T10b`) are unaffected.

### P3 — Low-Severity / Hygiene Findings

#### P3-1: Disabled TLS sub-objects silently consume and ignore their fields
- **Location**: `crates/singbox-config/src/tls_transport.rs:314-368` (`utls.enabled: false` + `fingerprint`), `:370-438` (`reality.enabled: false` + `public_key`/`short_id`), `:440-503` (`ech.enabled: false` + `key`/`config`); same pattern in `parse_server_tls` `:723-919`.
- **Verbatim probes** (`check --json`, both `rc=0`):
  ```text
  === utls_disabled_fp.json ===
  {"ok":true,"errors":[]}
  === reality_disabled_bad.json ===
  {"ok":true,"errors":[]}
  ```
  (The second config has `reality.enabled: false` with deliberately invalid `public_key` and `short_id`; both are silently discarded rather than validated or flagged as conflict.) Low impact because the feature is off, but this is a zero-silent-ignore hole (typos/leftover values pass `check`). Fix: reject non-default fields under disabled sub-objects with `conflict` (as already done for `tls.enabled: false` + `insecure`/`alpn`/cert).

#### P3-2: `.srs` decoder ignores trailing bytes after declared rules
- **Location**: `crates/singbox-config/src/srs.rs:160-175`: after reading `rule_count` rules, `parse_srs` returns `Ok(SrsRuleSet { ... })` without checking `reader.pos == inflated.len()`.
- **Verbatim probe** (minimal valid `.srs` v1 with `rule_count=0`, then appended `EXTRA_TRAILING_GARBAGE_BYTES`):
  ```text
  === srs_ok.json ===
  {"ok":true,"errors":[]}
  rc=0
  === srs_trailing.json ===
  {"ok":true,"errors":[]}
  rc=0
  ```
  Trailing data should be rejected as `invalid_value` (malformed/corrupt `.srs` detection; also prevents format drift from hiding extra rules).

#### P3-3 (re-confirmed open from `VERIFY.md` P3-3): Same-family domain matchers inside logical FakeIP DNS subrules are still `AND`-ed
- **Location**: `crates/singbox-config/src/dns.rs:1405-1476` (`parse_dns_logical_subrule`): `domain`, `domain_suffix`, and `domain_keyword` are each pushed as separate `exprs` entries and combined with `AND,` at `:1467-1473`, unlike the fixed top-level route/`.srs` path (`route.rs:1484-1524`, `srs.rs:870-930`). Low-impact corner case; align in v0.2.1.

#### P3-4 (re-confirmed open from `VERIFY.md` P3-2): Build script hardcoded paths and loopback port TOCTOU
- `scripts/build-matrix.sh` still hardcodes `/home/hatch/...` (not packaged in tarball; no such strings in shipped Rust/examples). `bins/sing-box/src/rule_set_sync.rs:137-146` still binds-and-drops `127.0.0.1:0` before Concord binds the internal detour listener. Both already disclosed by `VERIFY.md`.

---

## 2. Focus-Area Spot Checks (positive results and notes)

### 2.1 Server inbound auth / TLS correctness (`crates/singbox-config/src/inbounds.rs`, `tls_transport.rs`)
- All 10 server inbound parsers map users/secrets into Concord's `users` map / user list with non-empty `req_str` passwords/UUIDs (except P2-1 ShadowTLS v2 inbound). Duplicate named users are rejected in the `anytls`/`hysteria2` user maps (`parse_name_password_users_map:2015-2045`), duplicate TUIC UUIDs and Mieru usernames are rejected (`inbounds.rs:1381-1391`, `1751-1760`).
- Certificate presence rules match SPEC §5.4.3: TCP listeners require cert+key (`tls_transport.rs:923-940`), QUIC `hysteria2`/`tuic` allow auto-self-signed when omitted (`kind == Quic` exemption), inline vs `_path` conflicts are caught (`:267-311`, `:633-680`), and missing PEM files are read/validated and inlined at check time (`read_pem_file:96-125`). `read_pem_file` validates only non-empty content; malformed PEM contents are caught later by `concord_proxy::server::build` in the dry-run gate (`lib.rs:522-550`).
- REALITY validation covers disabled-with-TLS conflict, 32-byte URL-safe base64 private key, even-length hex `short_id <= 16`, handshake requirement and `server_name` requirement; server ALPN accepts only carrier-compatible values and rejects `h3` on TCP (`:683-719`); ECH is rejected on QUIC (`:749-754`) and requires `key`/`key_path` on TCP (`:755-777`) — except the P2-2 REALITY early-return drop.
- ShadowTLS inbound detour folding matches SPEC §5.4.4 #8: unknown targets → `invalid_value` (`inbounds.rs:340-350`), incompatible target types → `engine_unsupported` (`:352-364`), TLS/REALITY-already-enabled target → `conflict` (`:365-375`), `listen_port: 0` allowed only for wrapped detour targets (`:403-417`), `IN-NAME` rewrite set recorded for wrapped targets (`:404-409`), and wrapped listeners get `shadow-tls` block; `allow-insecure` is inserted only for plain non-TLS, non-decryption VLESS/Trojan listeners (`inbounds.rs:440-442`, `:1143`, `:1254`).
- Gate wiring is real: `translate_internal` runs `parse_raw_str` + `load_raw`, rejects quarantined outbounds (`lib.rs:371-384`), skipped listeners (`:386-403`), any `Level::Warning` notice (`:405-425`), and runs `build_outbound` + `server::build` dry-runs for every proxy/listener (`:431-441`, `:479-553`). My `reality_ech.json` probe used this gate to prove ECH was dropped.

### 2.2 Silent-ignore risks
- Strict `ObjectCursor::finish` does error on every unknown key (`cursor.rs:546-556`), and the five v0.1 hardening fixes are present and covered by passing tests (`t2`/`v02_matrix`).
- The remaining silent-ignore holes I found are P2-2 (ECH dropped with REALITY), P3-1 (disabled TLS sub-object fields ignored), and P2-1 (missing ShadowTLS v2 secret accepted). No broad hidden `let _ =` swallowing was found in parsers; the few `let _ = take_raw(...)` occurrences in `inbounds.rs:745-747` and `tls_transport.rs:1054-1080` are deliberate pre-consumption before emitting an explicit `engine_unsupported` diagnostic, not silent acceptance.
- `route.rules[]` action discipline (`sniff`/`route`/`reject`/`hijack-dns`/`resolve`) matches §4.2 #3; match-all terminal `MATCH,<target>` short-circuiting and `route.final` validation match §5.7.2 (`route.rs:191-225`, `:823-1085`).

### 2.3 `.srs` parser safety
- Header/magic/version checks, zlib bounded inflate (`take(MAX+1)`), LEB128 overflow check (`srs.rs:222-237`), list-count-vs-remaining-bytes guards (`:248-276`), recursion depth cap (`:289-301`), trie node cap (`:476-481`), IPSet range count cap (`:604-610`), and range start>end checks are all present. Split math for IPv4/IPv6 ranges has overflow checks and full-range shortcuts (`:667-713`).
- The safety defect is the *output* budget (P2-3); trailing-byte acceptance is P3-2. No unsafe code or panics were found in the decoder paths (indexing in `read_domain_trie` is bounded by `num_nodes = label_len + 1`; `child = e+1 <= label_len`).

### 2.4 Tailscale / MASQUE honesty
- **Tailscale**: `is_tsnet_available()` is `false` unconditionally on `linux` + `musl` and probes `concord_tsnet::Library::get()` otherwise (`lib.rs:467-477`); with no `libconcord_tsnet.so` present (confirmed `find / -name 'libconcord_tsnet.so*'` empty), `check` fails closed at `$.endpoints[0]`:
  ```text
  === tailscale.json ===
  {"ok":false,"errors":[{"path":"$.endpoints[0]","code":"engine_unsupported","message":"tailscale endpoint requires libconcord_tsnet.so (Go tsnet runtime), which is unavailable in this build/environment"}]}
  rc=1
  ```
  `README.md` (lines 62-72), `REPORT.md` §8.3, and `VERIFY.md` §4 all explicitly mark Tailscale runtime as `UNVERIFIED` and gated; `version` omits `with_tailscale` per SPEC. Translation fields (`state_directory`, `auth_key`, `control_url`, `ephemeral`, `hostname`, `accept_routes`, `exit_node`, `exit_node_allow_lan_access`, `detour`→`dialer-proxy`, `bind_interface`, `routing_mark`) are mapped in `outbounds.rs:3485-3609`, with unsupported fields explicitly rejected. Honest.
- **MASQUE**: Concord genuinely contains `crates/proxy/src/masque/{config,connect,datagram,h2,h3,session}.rs` and `crates/config/src/proxy/parse/masque.rs`; `parse_masque` (`outbounds.rs:3303-3483`) enforces `network` (`""`/`h3-ip`/`h3-l4proxy`), `local_address`/`address` single-CIDR-per-family checks, URI scheme `http://`/`https://`, conflicting `sni` vs `tls.server_name`, `mtu` 40..=65535, rejects `multiplex`, and maps `tls.insecure`/`sni`, `quic` fields, `dns`, `remote_dns_resolve`. `README.md`/`REPORT.md`/`VERIFY.md` mark external WARP/MASQUE interop `UNVERIFIED`; that is accurate. No over-claim found. (Minor: `parse_masque` does not pre-validate a `masquerade`-style proxy URL for `uri` beyond scheme, and Hysteria2 `masquerade` object `type: "proxy"` URL scheme is left to Concord's `masquerade.rs`, which fails closed via skipped-listener gate rather than an inline JSONPath — low-impact, not separately scored.)

---

## 3. Verbatim Evidence (my independent runs on the delivered tree)

### 3.1 Test suite (`cargo test --offline --workspace`)
```text
Running unittests src/main.rs (.../sing_box-8086cd0ebddc8efb)
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
Running tests/cli_tests.rs (.../cli_tests-fa60ddff0bb13f61)
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.16s
Running unittests src/lib.rs (.../singbox_config-ea6aaa2f67396f07)
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
Running tests/spec_matrix.rs (.../spec_matrix-5d4b2c4ebd83535c)
test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
Running tests/v02_matrix.rs (.../v02_matrix-d5f3e321c5e925f8)
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
```
Total **42 passed, 0 failed** (matches `VERIFY.md` T0).

### 3.2 Release artifact checksums (`package/`)
```text
$ sha256sum -c SHA256SUMS
sing-box-v0.2.0-linux-amd64-glibc: OK
sing-box-v0.2.0-linux-amd64-musl: OK
sing-box-v0.2.0-linux-arm64-glibc: OK
sing-box-v0.2.0-linux-arm64-musl: OK
$ sha256sum -c singbox-rust-v0.2.0-linux-release.tar.gz.sha256
singbox-rust-v0.2.0-linux-release.tar.gz: OK
$ sha256sum package/singbox-rust-v0.2.0-linux-release.tar.gz
f1ec4e064e5e862f59b6b6f5a0d4a92f93ec8132aa7669107ba197ff3b306cf4  package/singbox-rust-v0.2.0-linux-release.tar.gz
```
Matches `REPORT.md`/`VERIFY.md` hashes.

### 3.3 Probe results (all against `package/sing-box-v0.2.0-linux-amd64-glibc`, scratch `-D` containing an ephemeral self-signed ECDSA/Ed25519 test PEM)
```text
=== alpn.json (anytls inbound, tls.alpn ["http/1.1"], cert+key) ===
{"ok":true,"errors":[]}
rc=0
=== alpn_h2.json (anytls inbound, tls.alpn ["h2"]) ===
{"ok":true,"errors":[]}
rc=0
=== reality_ech.json (vmess inbound, REALITY + ECH key, no cert) ===
{"ok":true,"errors":[]}
rc=0
=== stls_v2_nopass.json (shadowtls v2 inbound without password, detour inner shadowsocks) ===
{"ok":true,"errors":[]}
rc=0
=== stls_v2_out_nopass.json (shadowtls v2 outbound without password) ===
{"ok":false,"errors":[{"path":"$.outbounds[0].password","code":"missing_required_field","message":"shadowtls v2 requires non-empty password"}]}
rc=1
=== utls_disabled_fp.json (vless tls.utls.enabled:false + fingerprint:"chrome") ===
{"ok":true,"errors":[]}
rc=0
=== reality_disabled_bad.json (vless tls.reality.enabled:false + invalid public_key/short_id) ===
{"ok":true,"errors":[]}
rc=0
=== srs_ok.json / srs_trailing.json (valid 0-rule .srs v1 vs same + trailing bytes) ===
{"ok":true,"errors":[]}
rc=0
{"ok":true,"errors":[]}
rc=0
=== tailscale.json (endpoints[].type="tailscale") ===
{"ok":false,"errors":[{"path":"$.endpoints[0]","code":"engine_unsupported","message":"tailscale endpoint requires libconcord_tsnet.so (Go tsnet runtime), which is unavailable in this build/environment"}]}
rc=1
```

### 3.4 Concord read-only / provenance spot-check
- `~/workspace/concord-openclash/src/concord` still contains the `crates/tsnet`, `crates/proxy/src/masque/`, listener parsers, and `crates/config/src/builtin.rs` examined here; I made zero edits there.
- No copies of upstream Go/Xray/tachyon sources observed in `crates/singbox-config` or `bins/sing-box`; `.srs` decoder is clean-room Rust in `srs.rs` with in-repo test encoder.
- `SPEC.md` §8.4 scope: all 6 items (plus loopback Hysteria2 UDP `EPERM` caveat) are clearly marked `UNVERIFIED` in `README.md` and `VERIFY.md`; my review does not change those labels. Tailscale runtime remains unavailable here; Hysteria2 live UDP transfer remains unverified in this container.

---

## 4. Bottom Line
**SHIP WITH NOTES.** No P0/P1 blockers; the delivered architecture, gate, tests, binaries, and explicit `UNVERIFIED` disclosures hold up. Before the next patch release, fix **P2-1** (ShadowTLS v2 inbound secret requirement), **P2-2** (fail closed on ECH+REALITY instead of dropping `ech-key`), and **P2-3** (bound `.srs` decoded output), plus the small P3 hygiene items. The four pre-existing/latent P3s (disabled-subfeature silent ignores, `.srs` trailing bytes, `dns.rs` logical domain ANDing, `rule_set_sync` port TOCTOU / build script paths) are non-blocking.
