# `singbox-rust` v0.2.0 Independent Verification Report (`acct3`)

- **Verifier**: `acct3` (Independent Verifier — read-only code audit + independent test execution; zero source modifications)
- **Date**: 2026-12-17 (Initial audit: `14:55 UTC`; Post-fix re-verification: `15:50 UTC`)
- **Target**: `/home/hatch/workspace/singbox-rust` v0.2.0 against `SPEC.md` v0.2 (`0.2.0`)
- **Overall Verdict**: **PASS (GO for v0.2.0 release, with explicit SPEC §8.4 `UNVERIFIED` scope disclosures)**
  - **P0**: 0
  - **P1**: 0 (`P1-1` **RESOLVED & RE-VERIFIED**: same-family matchers now OR in `.srs` classical translation and `route.rules[]`; verified via `cargo test` 42/42 and live loopback tests on both `amd64-glibc` and `amd64-musl`)
  - **P2**: 0 (`P2-1` **RESOLVED & RE-VERIFIED**: all 4 release binaries rebuilt cleanly between `15:12` and `15:43` UTC from a single identical Concord snapshot after the last Concord mtime at `13:32:59` UTC)
  - **P3**: 2 open non-blocking notes (`P3-1` **RESOLVED & RE-VERIFIED**; `P3-2`: hardcoded host paths in `scripts/build-matrix.sh` & bind-and-drop loopback port TOCTOU in `rule_set_sync.rs`; `P3-3`: `dns.rs` `parse_dns_logical_subrule` still ANDs `domain`/`domain_suffix`/`domain_keyword` inside logical fakeip DNS subrules)
  - **Sandbox-Blocked / Unverified**: Live Hysteria2 UDP datagram transfer (`T9b`) is blocked by the container sandbox (`sendto`/`sendmsg` on `AF_INET`/`SOCK_DGRAM` `127.0.0.1` returns `EPERM`), plus all 6 SPEC §8.4 unverified items (disclosed in `README.md`).

---

## 1. Per-Item Verification Matrix (PASS / FAIL)

| ID | SPEC Ref | Verification Item | Status | Summary |
|---|---|---|---|---|
| **T0** | §2.2, §8.1 | `cargo test --offline --workspace` | **PASS** | **42/42** tests passed (`cli_tests`: 4, `srs::tests`: 6, `spec_matrix`: 18, `v02_matrix`: 14), 0 failed, 0 ignored — includes 4 new regression tests for `P1-1` and `P3-1`. |
| **T1** | §4.1–§4.4, §8.1 | Strict Error Policy, v0.1 Hardening (F1–F7) & v0.2 Negative Matrix | **PASS** | All 5 v0.1 hardening items (F1–F4, F7), all v0.2 negative cases, secret hygiene (zero secret echoes), and 25 independent CLI edge-case probes pass on both `amd64-glibc` and `amd64-musl`. `P3-1` duplicate endpoint tag fix re-verified on both rebuilt binaries (emits only `conflict`, zero spurious `unknown_field`). |
| **T2** | §5.5, §8.1 | All 20 Outbounds + `endpoints[]` Dry-Run & Fail-Closed Tailscale Gate | **PASS** | All 14 v0.1 + 6 v0.2 outbounds (`anytls`, `naive` H2/H3, `shadowtls` detour folding, `mieru`, `snell`, `masque`) and `endpoints[]` (`wireguard`, `masque`, `tailscale`) pass unit dry-run; both release binaries fail closed with `engine_unsupported` at `$.endpoints[0]` for `tailscale`. |
| **T3** | §5.4, §8.1 | All 10 Server Protocol Inbounds & `server::build` Dry-Run | **PASS** | All 10 server types (`anytls`, `hysteria2`, `vmess`, `vless`, `trojan`, `shadowsocks`, `tuic`, `shadowtls` detour-folded + `IN-NAME` rewrite, `mieru`, `snell`) pass `load_raw` (`skipped=0`, `quarantined=0`) and `concord_proxy::server::build`; missing PEM paths caught in `check`. |
| **T4** | §5.7, §8.1 | Synthetic MT3000 Production-Shape Config Check | **PASS** | Independent 102-outbound + 3-server-inbound (`anytls` 12586, `hysteria2` 45896, `vmess` WS 10086) + 2-local-inbound + `default_domain_resolver` (both string & object forms) + independent Python-generated `.srs` v1/v2/v3 + remote `.srs` passed `check --json` (`rc=0`, `{"ok":true,"errors":[]}`) on both `amd64-glibc` and `amd64-musl`. |
| **T5** | §5.8.2, §8.1 | Clean-Room `.srs` Binary Decoder & Concord Translation | **PASS** (`P1-1` fixed) | Wire decoding (magic, v1–v4, zlib bounds, succinct trie `0x02`, binary IPSet `0x05`/`0x06`, logical rules, fail-closed rejections) and classical translation **PASS**. Re-verified in `crates/singbox-config/src/srs.rs:870-975` and `route.rs:1484-1611`: same-family domain (`domain`/`domain_suffix`/`domain_keyword`/`domain_regex`), destination port (`port`/`port_range`), and source port (`source_port`/`source_port_range`) matchers are OR-ed within a single category group while distinct categories remain AND-ed. |
| **T6** | §6, §8.1 | Xray-Unique Extensions (Outbound + Server Inbound) | **PASS** | All v0.1 `t3a`–`t3e` tests pass plus v0.2 server Vision, REALITY, XHTTP, ML-KEM `decryption`, and multiplex dry-runs. |
| **T7** | §3.1–§3.2, §8.1 | CLI `version`, `format`, Setuid Guard, `examples/*.json` | **PASS** | Re-verified on rebuilt `amd64-glibc` and `amd64-musl`: `version`/`-V` matches SPEC §3.2 verbatim (omits `with_tailscale`); `format` preserves key order with 2-space indent and single `\n`; setuid guard present at `bins/sing-box/src/main.rs:33-36`; 7/7 `examples/*.json` pass `check --json` (`{"ok":true,"errors":[]}`). |
| **T8** | §8.2 | Live Loopback Regression Smoke + `ip_version: 6`, Empty `reject`, & `P1-1` Multi-Field Rules | **PASS** | Verified independently on both `amd64-glibc` and `amd64-musl`: SOCKS5, HTTP, Mixed (SOCKS5+HTTP), Clash API auth (401/204 + selector->block), live `ip_version: 6` reject via `::1`, live match-all `{"action":"reject"}`, invalid/valid `SIGHUP`, `SIGTERM` `rc=0`. Post-fix live loopback re-verification confirms `route.rules[]` `domain`+`domain_suffix` reject (hit via `domain` and via `domain_suffix`), `port`+`port_range` reject (exact port, range port, and non-matching allow), and cross-category AND (`domain`+`domain_suffix` AND `port`+`port_range`) all **PASS** on both binaries. |
| **T9a** | §8.2 | Live Loopback Server <-> Client: VMess-WS | **PASS** | Verified independently on both `amd64-glibc` and `amd64-musl`: `200 OK` + exact body match (`ACCT3_INDEPENDENT_ECHO_BODY_V02`), clean `SIGTERM` `rc=0/0`. |
| **T9b** | §8.2 | Live Loopback Server <-> Client: Hysteria2 (QUIC/UDP) | **BLOCKED (UNVERIFIED)** | Server startup & UDP port bind verified in `/proc/net/udp` (`srv_alive=True`, `udp_bound=True`, `rc=0/0`) on both binaries. Live UDP transfer is blocked by container sandbox (`sendto`/`sendmsg` -> `EPERM`); properly disclosed in `README.md`. |
| **T9c** | §8.2 | Live Loopback Server <-> Client: AnyTLS (`padding_scheme` + PEM) | **PASS** | Verified independently on both `amd64-glibc` and `amd64-musl`: `200 OK` + exact body match (`ACCT3_INDEPENDENT_ECHO_BODY_V02`), clean `SIGTERM` `rc=0/0`. |
| **T10a** | §8.2 | Live Local `.srs` Binary Rule-Set Routing | **PASS** | Independently Python-generated `.srs` v1 (`domain` + `domain_suffix`, hitting `behavior: domain` fast-path) blocks exact + suffix domains and allows non-matching traffic (`200 OK`) on both `amd64-glibc` and `amd64-musl`. |
| **T10b** | §5.8.3, §8.2 | Live Remote `.srs` Binary Rule-Set Fetch, Cache, Detour & Routing | **PASS** (`P1-1` fixed) | HTTP fetch, atomic cache under `<dir>/cache/rule-sets/`, `Control::rule_provider_update`, working authenticated loopback `download_detour` via VMess-WS, and broken `download_detour` zero-fallback all **PASS**. Post-fix live loopback re-verification confirms remote `.srs` with `domain`+`domain_suffix` (item `0x02`) caches flat OR-semantics entries (`['DOMAIN,localhost', 'DOMAIN-SUFFIX,other-remote.invalid']` and `['DOMAIN,other-remote.invalid', 'DOMAIN-SUFFIX,localhost']`), rejects both exact and suffix matches (`hits=0`, `EMPTY_BODY`), allows non-matching traffic (`200_OK`, `hits=1`), and correctly combines `domain`+`domain_suffix` AND `port`+`port_range` inside a single `.srs` rule on both `amd64-glibc` and `amd64-musl`. |
| **T11a** | §7.1–§7.2, §8.3 | 4 Release Binaries (`file`, ELF, static musl, jemalloc, `LG_PAGE=12`, `SHA256SUMS`) | **PASS** | Re-verified on rebuilt 4 binaries (`15:12`–`15:43` UTC): all 4 exist (`0755`, stripped, no setuid), `sha256sum -c SHA256SUMS` 4/4 OK, musl binaries have `INTERP=0`/`NEEDED=0` + embedded `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`, `arm64-musl` `tikv-jemalloc-sys` build log confirms `--with-lg-page=12` / `LG_PAGE : 12`. |
| **T11b** | §1.3, §7.1, §8.3 | Release Tarball Contents, Perms, `LICENSE`, `README.md`, Extraction | **PASS** | Re-verified `singbox-rust-v0.2.0-linux-release.tar.gz` (`f1ec4e064e5e862f59b6b6f5a0d4a92f93ec8132aa7669107ba197ff3b306cf4`, `64,900,406` bytes, `.sha256` OK); `0755` dir modes (`singbox-rust-v0.2.0/`, `examples/`); full GPLv3 `LICENSE` (35,149 bytes); `README.md` with `UNVERIFIED` block; `SPEC.md`; 7 `examples/*.json`; extracted 4 binaries pass `sha256sum -c SHA256SUMS` 4/4 OK and match repo root files byte-for-byte. |
| **T11c** | §1.3, §8.3 | Clean-Room Provenance & Concord Read-Only Audit | **PASS** (`P2-1` fixed) | Frontend code is clean-room (zero copied Go/xray/tachyon code, zero `/home/hatch` paths in `crates/`/`bins/`/`examples/`). All 4 rebuilt release binaries (`15:12`–`15:43` UTC) were compiled from a single identical Concord snapshot (`HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`, `git diff | sha256sum`: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56`, zero Concord changes after `13:32:59` UTC). |

---

## 2. Severity Findings (P0–P3)

### P0 — Critical Blockers
*None.*

### P1 — High-Severity Functional / Security Defects
*None open.*

#### `P1-1` (**RESOLVED & RE-VERIFIED**): Same-Family Matchers (`domain`/`domain_suffix`/`domain_keyword`/`domain_regex` and `port`/`port_range`) Incorrectly `AND`-ed in `.srs` Classical Translation and `route.rules[]`
- **Locations**:
  - `crates/singbox-config/src/srs.rs:870-975` (`default_rule_field_groups`) and `crates/singbox-config/src/srs.rs:819-833` (`emit_classical_rule`)
  - `crates/singbox-config/src/route.rs:1484-1611` (`collect_common_match_exprs`)
- **Resolution Verified**:
  - `default_rule_field_groups()` (`srs.rs`) and `collect_common_match_exprs()` (`route.rs`) now merge `domain` + `domain_suffix` + `domain_keyword` + `domain_regex` into a single `domain_atoms` OR group, `port` + `port_range` into a single `port_atoms` OR group, and `source_port` + `source_port_range` into a single `source_port_atoms` OR group, while preserving `AND` across distinct categories.
  - Regression unit tests added and passing (`srs::tests::p1_1_same_family_matchers_or_not_and_in_classical_srs`, `v02_matrix::p1_1_regression_remote_srs_domain_and_suffix_classical_or`, `v02_matrix::p1_1_regression_route_same_family_matchers_or_not_and`).
  - Live loopback re-verification on rebuilt `amd64-glibc` and `amd64-musl` passed all 7 live cases per binary (14/14 total; see Section 3.3).

### P2 — Medium-Severity Defects
*None open.*

#### `P2-1` (**RESOLVED & RE-VERIFIED**): Mid-Matrix Concord Source Skew Across the 4 Release Binaries (SPEC §8.3 Audit Drift)
- **Resolution Verified**: All 4 release binaries were rebuilt cleanly between `2026-12-17 15:12:24 UTC` and `15:43:21 UTC` against one immutable Concord working-tree snapshot (`HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`, `git diff | sha256sum`: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56`; latest Concord modified file mtime: `2026-12-17 13:32:59 UTC`).

### P3 — Low-Severity / Hygiene Findings

#### `P3-1` (**RESOLVED & RE-VERIFIED**): Spurious `unknown_field` Diagnostics After Duplicate Endpoint Tag Conflict
- **Location**: `crates/singbox-config/src/outbounds.rs:586-593`
- **Resolution Verified**: Unit test `v02_matrix::p3_1_duplicate_endpoint_tag_no_spurious_unknown_field` passes and live CLI check on both rebuilt binaries emits only the `conflict` error:
  ```text
  ./sing-box-v0.2.0-linux-amd64-glibc dup-ep rc=1 out={"ok":false,"errors":[{"path":"$.endpoints[0].tag","code":"conflict","message":"duplicate outbound/endpoint tag \"dup\""}]}
  ./sing-box-v0.2.0-linux-amd64-musl dup-ep rc=1 out={"ok":false,"errors":[{"path":"$.endpoints[0].tag","code":"conflict","message":"duplicate outbound/endpoint tag \"dup\""}]}
  ```

#### `P3-2` (Open, Non-Blocking): Hardcoded Host Paths in `scripts/build-matrix.sh` & Bind-and-Drop Port Allocation in `rule_set_sync.rs`
- **Locations**:
  - `scripts/build-matrix.sh:4,8,9,14,16,61` hardcodes `/home/hatch/...` paths (not packaged in the release tarball; zero `/home/hatch` strings exist in `crates/`, `bins/`, `examples/`, `README.md`, or `Cargo.toml`).
  - `bins/sing-box/src/rule_set_sync.rs:137-146` (`pick_ephemeral_loopback_port`) binds and immediately drops `127.0.0.1:0`, leaving a brief TOCTOU window before Concord binds the internal detour listener.

#### `P3-3` (Open, Non-Blocking): Same-Family Domain Matchers Inside Logical FakeIP DNS Subrules
- **Location**: `crates/singbox-config/src/dns.rs:1405-1476` (`parse_dns_logical_subrule`)
- **Detail**: Standard non-logical DNS rules (`dns.rs:1005-1044`) properly OR `domain`, `domain_suffix`, and `domain_keyword`. However, `parse_dns_logical_subrule` (used only for nested `dns.rules[].type == "logical"` fakeip subrules) still appends `domain`, `domain_suffix`, and `domain_keyword` as separate `AND` groups in `exprs`. Low-impact corner case; recommended to align in v0.2.1.

---

## 3. Verbatim Verification Evidence (Post-Fix Re-Verification)

### 3.1 `cargo test --offline --workspace` (T0 / T1–T7)
```text
rustc 1.100.0 (0ef1bc386 2026-11-09)
cargo 1.100.0 (3acc79c0c 2026-11-05)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 50.38s
     Running unittests src/main.rs (target/debug/build/sing-box/8086cd0ebddc8efb/out/sing_box-8086cd0ebddc8efb)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cli_tests.rs (target/debug/build/sing-box/fa60ddff0bb13f61/out/cli_tests-fa60ddff0bb13f61)

running 4 tests
test cli_check_negative_json_report_contains_jsonpath_and_code ... ok
test cli_version_output_matches_spec ... ok
test cli_format_stdout_check_and_write ... ok
test cli_check_all_examples_pass ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.59s

     Running unittests src/lib.rs (target/debug/build/singbox-config/ea6aaa2f67396f07/out/singbox_config-ea6aaa2f67396f07)

running 6 tests
test srs::tests::ip_range_splitting_handles_arbitrary_ranges ... ok
test srs::tests::p1_1_same_family_matchers_or_not_and_in_classical_srs ... ok
test srs::tests::roundtrip_srs_v3_classical_and_logical ... ok
test srs::tests::roundtrip_srs_v1_domain_trie_and_optimal_behavior ... ok
test srs::tests::srs_rejects_bad_magic_bad_version_and_unsupported_item ... ok
test srs::tests::roundtrip_srs_v2_ipset_v4_v6_and_optimal_behavior ... ok

test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/spec_matrix.rs (target/debug/build/singbox-config/5d4b2c4ebd83535c/out/spec_matrix-5d4b2c4ebd83535c)

running 18 tests
test t1_duplicate_tun_inbound ... ok
test t1_invalid_reality_public_key_and_short_id ... ok
test t1_unknown_top_level_key ... ok
test t1_invalid_utls_fingerprint ... ok
test t1_ruleset_format_and_non_dns_protocol_and_ui_download_url ... ok
test t1_unsupported_top_level_key_ntp_and_unknown_endpoint_type ... ok
test t1_unsupported_security_field_tls_min_version ... ok
test t1_unsupported_tun_flags ... ok
test t1_unknown_nested_key_in_outbound ... ok
test t1_vless_invalid_encryption ... ok
test t1_vless_vision_conflicts ... ok
test t3c_vless_mlkem768_encryption ... ok
test t3a_vless_vision_reality_utls ... ok
test t2_all_14_outbound_types_build_cleanly ... ok
test t4_format_json_preserves_order_and_canonicalizes ... ok
test t3d_multiplex_smux_yamux_h2mux_with_brutal ... ok
test t3e_dns_fakeip_doh3_detour_and_inline_ruleset ... ok
test t3b_vless_xhttp_all_4_modes_and_split_download ... ok

test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

     Running tests/v02_matrix.rs (target/debug/build/singbox-config/d5f3e321c5e925f8/out/v02_matrix-d5f3e321c5e925f8)

running 14 tests
test t1_v01_hardening_f1_tls_disabled_conflicts ... ok
test p3_1_duplicate_endpoint_tag_no_spurious_unknown_field ... ok
test t1_v01_hardening_f3_route_rule_action_field_discipline ... ok
test t1_v01_hardening_f2_ss_v2ray_plugin_allowlist ... ok
test p1_1_regression_remote_srs_domain_and_suffix_classical_or ... ok
test t1_v01_hardening_f7_wireguard_conflicts ... ok
test p1_1_regression_route_same_family_matchers_or_not_and ... ok
test t1_v01_hardening_f4_dns_detour_and_empty_rule ... ok
test t1_v02_negative_matrix ... ok
test t2_tailscale_endpoint_schema_translation_and_fail_closed_tsnet_gate ... ok
test t3_all_10_server_protocol_inbounds_build_cleanly ... ok
test t2_v02_new_outbounds_and_endpoints_build_cleanly ... ok
test t5_srs_binary_ruleset_v1_v2_v3_and_remote_modes ... ok
test t4_synthetic_mt3000_prod_shape_config_check ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s

   Doc-tests singbox_config

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 3.2 CLI `version`, `examples/*.json`, `P3-1` Check, Prod-Shape Config & Negative Checks
```text
--- ./sing-box-v0.2.0-linux-amd64-glibc version ---
sing-box version 0.2.0-rust

Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-gnu, glibc, system)
Engine: concord 0.1.0
Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
  ./sing-box-v0.2.0-linux-amd64-glibc full-dns-fakeip-tun.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc minimal-direct.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc outbounds-v02-all.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc server-inbounds-v02.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc vless-mlkem-encryption.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc vless-reality-vision.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-glibc vless-xhttp-split.json -> {"ok":true,"errors":[]}
--- ./sing-box-v0.2.0-linux-amd64-musl version ---
sing-box version 0.2.0-rust

Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
Engine: concord 0.1.0
Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
  ./sing-box-v0.2.0-linux-amd64-musl full-dns-fakeip-tun.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl minimal-direct.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl outbounds-v02-all.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl server-inbounds-v02.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl vless-mlkem-encryption.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl vless-reality-vision.json -> {"ok":true,"errors":[]}
  ./sing-box-v0.2.0-linux-amd64-musl vless-xhttp-split.json -> {"ok":true,"errors":[]}
=== P3-1 duplicate endpoint tag check ===
  ./sing-box-v0.2.0-linux-amd64-glibc dup-ep rc=1 out={"ok":false,"errors":[{"path":"$.endpoints[0].tag","code":"conflict","message":"duplicate outbound/endpoint tag \"dup\""}]}
  ./sing-box-v0.2.0-linux-amd64-musl dup-ep rc=1 out={"ok":false,"errors":[{"path":"$.endpoints[0].tag","code":"conflict","message":"duplicate outbound/endpoint tag \"dup\""}]}
```

*(Earlier baseline CLI probes — synthetic MT3000 prod-shape config with both `default_domain_resolver` string & object forms, `tailscale` fail-closed gate, F1–F7 hardening, v0.2 negative matrix, and `format` — all passed as recorded in initial audit.)*

### 3.3 Live Loopback Re-Verification (`P1-1` Fix: `route.rules[]` & Remote `.srs`) + Baseline Serve Smoke (T8, T9a–T9c, T10a, T10b)

#### Post-Fix Live Loopback `P1-1` Re-Verification (Rebuilt `amd64-glibc` & `amd64-musl`)
```text
================ sing-box-v0.2.0-linux-amd64-glibc ================
[route domain+domain_suffix (hit=domain)] PASS localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[route domain+domain_suffix (hit=suffix)] PASS localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[route port+port_range] PASS port(39107)=EMPTY_BODY(body=False,hits=0) range(40769:40770->40769)=EMPTY_BODY(body=False,hits=0) allowed(44943)=200_OK(body=True,hits=1) rc=0
[route cross-category AND] PASS both(localhost:39107)=EMPTY_BODY(body=False) dom_only(localhost:44943)=200_OK(body=True) port_only(127.0.0.1:39107)=200_OK(body=True) rc=0
[remote-srs domain+suffix (hit=domain)] PASS http_hits=1 cache=['DOMAIN,localhost', 'DOMAIN-SUFFIX,other-remote.invalid'] localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[remote-srs domain+suffix (hit=suffix)] PASS http_hits=1 cache=['DOMAIN,other-remote.invalid', 'DOMAIN-SUFFIX,localhost'] localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[remote-srs domain+suffix AND port+port_range] PASS http_hits=1 cache=['AND,((OR,((DOMAIN,other-remote.invalid),(DOMAIN-SUFFIX,localhost))),(OR,((DST-PORT,1),(DST-PORT,39107-39107))))'] both=EMPTY_BODY(body=False) dom_only=200_OK(body=True) port_only=200_OK(body=True) rc=0
================ sing-box-v0.2.0-linux-amd64-musl ================
[route domain+domain_suffix (hit=domain)] PASS localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[route domain+domain_suffix (hit=suffix)] PASS localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[route port+port_range] PASS port(42539)=EMPTY_BODY(body=False,hits=0) range(44267:44268->44267)=EMPTY_BODY(body=False,hits=0) allowed(43611)=200_OK(body=True,hits=1) rc=0
[route cross-category AND] PASS both(localhost:42539)=EMPTY_BODY(body=False) dom_only(localhost:43611)=200_OK(body=True) port_only(127.0.0.1:42539)=200_OK(body=True) rc=0
[remote-srs domain+suffix (hit=domain)] PASS http_hits=1 cache=['DOMAIN,localhost', 'DOMAIN-SUFFIX,other-remote.invalid'] localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[remote-srs domain+suffix (hit=suffix)] PASS http_hits=1 cache=['DOMAIN,other-remote.invalid', 'DOMAIN-SUFFIX,localhost'] localhost=EMPTY_BODY(body=False,hits=0) 127.0.0.1=200_OK(body=True,hits=1) rc=0
[remote-srs domain+suffix AND port+port_range] PASS http_hits=1 cache=['AND,((OR,((DOMAIN,other-remote.invalid),(DOMAIN-SUFFIX,localhost))),(OR,((DST-PORT,1),(DST-PORT,42539-42539))))'] both=EMPTY_BODY(body=False) dom_only=200_OK(body=True) port_only=200_OK(body=True) rc=0
OVERALL_LIVE_P1_1_REVERIFY=PASS
```

#### Baseline Loopback Serve Suite (Initial Audit — Unchanged Paths: T8, T9a–T9c, T10a, T10b Detour)
```text
UDP_LOOPBACK_IPV4: FAILED errno=1 (EPERM) msg=[Errno 1] Operation not permitted
TCP_LOOPBACK_IPV6: OK port=48897

================ sing-box-v0.2.0-linux-amd64-glibc ================
[T8] PASS (socks/http/mixed(s5+http)=200, ip_version6=EMPTY_BODY, match-all-reject=EMPTY_BODY, api-auth=401/204, sel->block=EMPTY_BODY, invalid+valid SIGHUP OK, SIGTERM rc=0)
[T9a VMess-WS] PASS (200 OK + exact body match, rc=0/0)
[T9b Hysteria2] srv_alive=True udp_bound=True cli_ready=True transfer=EMPTY_BODY body_ok=False rc=0/0 notes=['sendmsg error: Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" }']
[T9c AnyTLS] PASS (200 OK + exact body match, rc=0/0)
[T10a Local .srs] PASS (exact=EMPTY_BODY, suffix=EMPTY_BODY, allowed=200 OK, rc=0)
[T10b-detour zero-fallback] PASS (dead download_detour did NOT fall back to direct: hits=0, rc=0)
[T10b working download_detour via VMess-WS] cache='DOMAIN,localhost' localhost_blocked=True st=EMPTY_BODY rc=0/0

================ sing-box-v0.2.0-linux-amd64-musl ================
[T8] PASS (socks/http/mixed(s5+http)=200, ip_version6=EMPTY_BODY, match-all-reject=EMPTY_BODY, api-auth=401/204, sel->block=EMPTY_BODY, invalid+valid SIGHUP OK, SIGTERM rc=0)
[T9a VMess-WS] PASS (200 OK + exact body match, rc=0/0)
[T9b Hysteria2] srv_alive=True udp_bound=True cli_ready=True transfer=EMPTY_BODY body_ok=False rc=0/0 notes=['sendmsg error: Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" }']
[T9c AnyTLS] PASS (200 OK + exact body match, rc=0/0)
[T10a Local .srs] PASS (exact=EMPTY_BODY, suffix=EMPTY_BODY, allowed=200 OK, rc=0)
[T10b-detour zero-fallback] PASS (dead download_detour did NOT fall back to direct: hits=0, rc=0)
```

### 3.4 Rebuilt Release Binaries (`file`, `stat`, `readelf`, `strings`, `SHA256SUMS`, `LG_PAGE=12`)
```text
=== SHA256SUMS ===
6ee40078fdefca422e4ab57b5a2126e6dcfdfcc954caa343fff0809359d6f8e6  sing-box-v0.2.0-linux-amd64-glibc
d5540fef6cd0a203f06a959c133a1c4c52c5a14b397ba549e32d81c468c7fc5a  sing-box-v0.2.0-linux-amd64-musl
ed54eab5838ab161d16ac077cce28a07a18191dd6cf488eb72dce8d647c2d46e  sing-box-v0.2.0-linux-arm64-glibc
a889e5da300324c9de06e6966619735f8a3eab6026a312cf4a356723c895baf7  sing-box-v0.2.0-linux-arm64-musl
=== sha256sum -c SHA256SUMS ===
sing-box-v0.2.0-linux-amd64-glibc: OK
sing-box-v0.2.0-linux-amd64-musl: OK
sing-box-v0.2.0-linux-arm64-glibc: OK
sing-box-v0.2.0-linux-arm64-musl: OK
=== tarball sha256 ===
f1ec4e064e5e862f59b6b6f5a0d4a92f93ec8132aa7669107ba197ff3b306cf4  singbox-rust-v0.2.0-linux-release.tar.gz
singbox-rust-v0.2.0-linux-release.tar.gz: OK
=== file on 4 binaries ===
sing-box-v0.2.0-linux-amd64-glibc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=4f2261c4af2d1969ffd00b37d9d2bcafa23ac8f3, stripped
sing-box-v0.2.0-linux-amd64-musl:  ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=b501ed6798c5c88816a3f09dc11a20af1f94a90d, stripped
sing-box-v0.2.0-linux-arm64-glibc: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=df736f07846060d1f0be8212108be5657921f95d, for GNU/Linux 3.7.0, stripped
sing-box-v0.2.0-linux-arm64-musl:  ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
=== stat permissions, sizes, mtimes ===
755 40319744 2026-12-17 15:12:24.291306681 +0000 sing-box-v0.2.0-linux-amd64-glibc
755 41216776 2026-12-17 15:22:18.556323041 +0000 sing-box-v0.2.0-linux-amd64-musl
755 34624816 2026-12-17 15:31:53.467338869 +0000 sing-box-v0.2.0-linux-arm64-glibc
755 33990560 2026-12-17 15:43:21.515357811 +0000 sing-box-v0.2.0-linux-arm64-musl
=== readelf INTERP & NEEDED & jemalloc ===
--- sing-box-v0.2.0-linux-amd64-glibc ---
INTERP: 1 (/lib64/ld-linux-x86-64.so.2)
NEEDED: 5 ([libstdc++.so.6], [libgcc_s.so.1], [libm.so.6], [libc.so.6], [ld-linux-x86-64.so.2])
--- sing-box-v0.2.0-linux-amd64-musl ---
INTERP: 0
NEEDED: 0
sing-box-v0.2.0-linux-amd64-musl jemalloc: narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false
--- sing-box-v0.2.0-linux-arm64-glibc ---
INTERP: 1 (/lib/ld-linux-aarch64.so.1)
NEEDED: 5 ([libstdc++.so.6], [libgcc_s.so.1], [libm.so.6], [libc.so.6], [ld-linux-aarch64.so.1])
--- sing-box-v0.2.0-linux-arm64-musl ---
INTERP: 0
NEEDED: 0
sing-box-v0.2.0-linux-arm64-musl jemalloc: narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false
=== tikv-jemalloc-sys arm64-musl build log ===
../target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/4c947a535e29edf7/run/stdout:49:--with-lg-page=12
../target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/4c947a535e29edf7/run/stdout:276:LG_PAGE            : 12
```

### 3.5 Release Tarball Contents & Extraction Integrity
```text
=== Tarball listing ===
drwxr-xr-x root/root         0 2026-12-17 15:43 singbox-rust-v0.2.0/
-rw-r--r-- root/root     35149 2026-12-17 15:43 singbox-rust-v0.2.0/LICENSE
-rw-r--r-- root/root      7055 2026-12-17 15:43 singbox-rust-v0.2.0/README.md
-rw-r--r-- root/root     85951 2026-12-17 15:43 singbox-rust-v0.2.0/SPEC.md
-rw-r--r-- root/root       398 2026-12-17 15:43 singbox-rust-v0.2.0/SHA256SUMS
-rwxr-xr-x root/root  33990560 2026-12-17 15:43 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-musl
-rwxr-xr-x root/root  34624816 2026-12-17 15:43 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-glibc
-rwxr-xr-x root/root  41216776 2026-12-17 15:43 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-musl
-rwxr-xr-x root/root  40319744 2026-12-17 15:43 singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-glibc
drwxr-xr-x root/root         0 2026-12-17 15:43 singbox-rust-v0.2.0/examples/
-rw-r--r-- root/root      2051 2026-12-17 15:43 singbox-rust-v0.2.0/examples/vless-xhttp-split.json
-rw-r--r-- root/root      1583 2026-12-17 15:43 singbox-rust-v0.2.0/examples/vless-reality-vision.json
-rw-r--r-- root/root      2181 2026-12-17 15:43 singbox-rust-v0.2.0/examples/vless-mlkem-encryption.json
-rw-r--r-- root/root      2761 2026-12-17 15:43 singbox-rust-v0.2.0/examples/server-inbounds-v02.json
-rw-r--r-- root/root      4030 2026-12-17 15:43 singbox-rust-v0.2.0/examples/outbounds-v02-all.json
-rw-r--r-- root/root       751 2026-12-17 15:43 singbox-rust-v0.2.0/examples/minimal-direct.json
-rw-r--r-- root/root      3860 2026-12-17 15:43 singbox-rust-v0.2.0/examples/full-dns-fakeip-tun.json

=== Tarball extraction & verification ===
755 220 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0
755 180 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/examples
644 35149 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/LICENSE
644 7055 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/README.md
644 85951 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/SPEC.md
644 398 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/SHA256SUMS
755 40319744 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-glibc
755 41216776 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/sing-box-v0.2.0-linux-amd64-musl
755 34624816 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-glibc
755 33990560 /tmp/tmp.A6tMX1LzLP/singbox-rust-v0.2.0/sing-box-v0.2.0-linux-arm64-musl
sing-box-v0.2.0-linux-amd64-glibc: OK
sing-box-v0.2.0-linux-amd64-musl: OK
sing-box-v0.2.0-linux-arm64-glibc: OK
sing-box-v0.2.0-linux-arm64-musl: OK
LICENSE identical
README.md identical
SPEC.md identical
examples/ identical
```

### 3.6 Concord Read-Only & Snapshot Consistency Audit (`P2-1` Resolved)
```text
Concord HEAD: 62ba5f98e7de41dc517dc0166fa4b15f241a26c4
Concord git diff | sha256sum (verified by acct3 post-rebuild): d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56  -
Latest modified Concord file mtime: 2026-12-17 13:32:59 UTC (bins/desktop/tests/log_allocation.rs)

Rebuilt binary mtimes in package/ (all post-13:32:59 UTC, single identical Concord snapshot):
2026-12-17 15:12:24 UTC sing-box-v0.2.0-linux-amd64-glibc
2026-12-17 15:22:18 UTC sing-box-v0.2.0-linux-amd64-musl
2026-12-17 15:31:53 UTC sing-box-v0.2.0-linux-arm64-glibc
2026-12-17 15:43:21 UTC sing-box-v0.2.0-linux-arm64-musl
```

---

## 4. Explicitly `UNVERIFIED` Scope (Per SPEC §8.4)

The following items CANNOT be proven by host-only unit and loopback verification and remain explicitly **`UNVERIFIED`**:

1. **Cross-implementation wire interoperability**: Live interop between `singbox-rust` (client outbounds and server inbounds) and external upstream Go `sing-box` 1.12, Xray-core, Caddy/NaiveProxy, Hysteria2, TUIC, Mieru, Snell, ShadowTLS, Cloudflare WARP MASQUE, and WireGuard peers. (`T9a` and `T9c` prove self-loopback Concord-client <-> Concord-server execution only.)
2. **Hysteria2 / QUIC live UDP loopback datagram transfer (`T9b`)**: Server startup and UDP bind succeeded, but live UDP datagram transfer is blocked in the container sandbox (`EPERM: Operation not permitted` on `sendto`/`sendmsg` to `127.0.0.1`).
3. **Third-party precompiled `.srs` corpora**: Decoding arbitrary externally published `.srs` binaries (e.g., `SagerNet/sing-geosite`, `MetaCubeX/meta-rules-dat`) was not tested; only clean-room Rust and independently crafted Python `.srs` v1/v2/v3 fixtures matching SPEC §5.8.2 were verified.
4. **Tailscale (`endpoints[]` `type: "tailscale"`)**: Live tailnet connectivity is unverified and intentionally gated with `engine_unsupported` because `libconcord_tsnet.so` is absent (and static musl cannot `dlopen` it).
5. **Physical router TUN / TProxy / Redirect / FakeIP & real MT3000 config**: Live kernel packet capture and deployment on OpenWrt ARM64 hardware (GL-MT3000 / NanoPi R4S) with the real unredacted production configuration were not executed.
6. **Native ARM64 execution**: `sing-box-v0.2.0-linux-arm64-{glibc,musl}` were ELF/linkage/checksum-verified, not executed on native `aarch64` hardware.
7. **Long-running soak / RSS & binary size**: 24h–72h memory/connection soak testing was not run; binaries remain ~34–41 MiB due to the full Concord engine.
