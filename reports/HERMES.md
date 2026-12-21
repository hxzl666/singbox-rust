# Hermes Review — `singbox-rust` v0.1.0 MVP

- **Reviewer**: Hermes (final adjudicator)
- **Date**: 2026-12-17
- **Scope**: `SPEC.md`, `reports/REPORT.md` (acct2), `reports/VERIFY.md` (acct3), `README.md`, `LICENSE`, `package/`, spot-check of `crates/singbox-config/src` + `bins/sing-box/src/main.rs`
- **Modifications made**: none to source/binaries; wrote this file only (`reports/HERMES.md`) and a scratch probe dir `.hermes_probe/`
- **Verdict**: **SHIP WITH NOTES** — P0: 0, P1: 0, P2: 5 (4 code + 1 doc), P3: 8

Appropriate for internal / operator use and the R4S/MT3000 lab bench. Do not push to external redistribution until the four P2 silent-ignore holes are closed in v0.1.1; none of them affect a config that uses the documented field set as intended, but each lets a malformed or contradictory config pass `check` with exit 0.

---

## 1. Post-verify fixes (LICENSE + README) — VERIFIED FIXED

The two documentation P2s from `reports/VERIFY.md` (F5 missing GPL text, F6 README missing §8.4 UNVERIFIED scope) are fixed in the tree and in the repacked tarball. Binaries are byte-identical to the verified build.

### LICENSE present and complete
```text
$ head -3 LICENSE
                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007

 Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
$ wc -c LICENSE
35149 LICENSE
$ tail -2 LICENSE
<https://www.gnu.org/licenses/why-not-lgpl.html>.
$ grep -n "END OF TERMS AND CONDITIONS" LICENSE
621:                     END OF TERMS AND CONDITIONS
```
35,149 bytes = canonical `gpl-3.0.txt` length; toolchain license fields are consistent:
```text
Cargo.toml:12:license = "GPL-3.0-or-later"
crates/singbox-config/Cargo.toml:6:license.workspace = true
bins/sing-box/Cargo.toml:6:license.workspace = true
```

### README now carries the UNVERIFIED block (SPEC §8.4, all 4 items) + engine caveats
```text
## UNVERIFIED (v0.1)
- Live remote proxy wire interoperability (REALITY/Vision/XHTTP/ML-KEM/Hy2/TUIC/WG) not tested against real servers.
- TUN/TProxy/Redirect/FakeIP on physical OpenWrt ARM64 router not tested.
- ARM64 binaries not executed on native hardware.
- 24-72h soak/RSS not measured. Binary ~34-41MB (Concord engine), not yet size-optimized.
- uTLS non-REALITY is BoringSSL approximation; dns.disable_cache:true is rejected explicitly.
```

### Tarball repack verified; binaries unchanged
```text
$ sha256sum package/singbox-rust-v0.1.0-linux-release.tar.gz
46337e19f73068339b27d011019ef839ab7d7369fdf94d14dfe6a357687cf9a7  package/singbox-rust-v0.1.0-linux-release.tar.gz
$ cat package/singbox-rust-v0.1.0-linux-release.tar.gz.sha256
46337e19f73068339b27d011019ef839ab7d7369fdf94d14dfe6a357687cf9a7  singbox-rust-v0.1.0-linux-release.tar.gz
$ sha256sum package/sing-box-v0.1.0-linux-*          # matches package/SHA256SUMS 4/4
cb68ba7d72f1b88bdf80741ebb9c365c522ce99b151f9149a1627911fffb501a  package/sing-box-v0.1.0-linux-amd64-glibc
1199608e46932f816c1fc43942fdd3e8045557ba16a0e74c9111b65d898c02c9  package/sing-box-v0.1.0-linux-amd64-musl
b2a9313d90f2c13b92b5a16bfb4e8f9784e7efd6975bd0ed397a7d70b1b46994  package/sing-box-v0.1.0-linux-arm64-glibc
1bc9c4ab656481dd7528983b20556908f147ad0dc7b19038217db06eb60db169  package/sing-box-v0.1.0-linux-arm64-musl
$ (extract to scratch && cd singbox-rust-v0.1.0 && sha256sum -c SHA256SUMS)
sing-box-v0.1.0-linux-amd64-glibc: OK
sing-box-v0.1.0-linux-amd64-musl: OK
sing-box-v0.1.0-linux-arm64-glibc: OK
sing-box-v0.1.0-linux-arm64-musl: OK
$ cmp README.md ~/workspace/singbox-rust/README.md && cmp LICENSE … && cmp SPEC.md …
README_IDENTICAL / LICENSE_IDENTICAL / SPEC_IDENTICAL
$ tar -tzvf package/singbox-rust-v0.1.0-linux-release.tar.gz | head -5
drwxrwx--- root/root         0 2026-12-17 11:27 singbox-rust-v0.1.0/
-rw-r--r-- root/root     35149 2026-12-17 11:27 singbox-rust-v0.1.0/LICENSE
-rw-r--r-- root/root     60821 2026-12-17 11:27 singbox-rust-v0.1.0/SPEC.md
-rw-r--r-- root/root      2795 2026-12-17 11:27 singbox-rust-v0.1.0/README.md
-rw-r--r-- root/root       398 2026-12-17 11:27 singbox-rust-v0.1.0/SHA256SUMS
```
So F5 and F6 of `reports/VERIFY.md` are **CLOSED**.

---

## 2. Independent re-execution of the verifier's four P2 repros — ALL 4 STILL REPRODUCE

Run against the shipped `package/sing-box-v0.1.0-linux-amd64-musl` (sha `1199608e…`, unchanged):

```text
--- c1: tls.enabled=false + insecure:true + ech.enabled:true + utls.enabled:true (vless) ---
OK
EXIT=0
--- c6: shadowsocks v2ray-plugin plugin_opts="tls;bogus_key=123" ---
OK
EXIT=0
--- c2: route rule {inbound:["s1"],domain:["example.com"],outbound:"block",action:"sniff"} ---
OK
EXIT=0
--- c3: dns.servers=[{tag:loc,type:local,detour:block}], dns.rules=[{action:"reject"}] ---
OK
EXIT=0
--- c7: wireguard address=[/32,/32] + peers[] + top-level peer_public_key ---
OK
EXIT=0
```

Code confirms the mechanism in each case:
- `crates/singbox-config/src/tls_transport.rs` (~lines 219-259, 337-390): the `ech` and `utls` branches fire on `enabled` of their own sub-object only; only `reality` checks `if !enabled { … Conflict }`. `apply_tls_to_map` then emits `"tls": false` alongside `client-fingerprint` / `ech-opts`, which Concord ignores for a non-TLS outbound.
- `crates/singbox-config/src/outbounds.rs` (~lines 1058-1078): `"v2ray-plugin" => { … _ => { opts.insert(k.to_owned(), Value::String(v.to_owned())); } }` — the only branch that fails closed is `obfs-local` (explicit `UnsupportedValue` on unknown key).
- `crates/singbox-config/src/route.rs` (~lines 462-510): `cur.finish(diags)` runs before the `match effective_action`; in `"sniff"` the `field_exprs` and `outbound` are never inspected (only `timeout`/`sniffer`/`override_destination` are validated), so a rule that pairs a matcher + `outbound` with `action:"sniff"` silently turns into a global sniffer with no routing effect.
- `crates/singbox-config/src/dns.rs` (~lines 228-266): `detour_concord` is computed before the `match stype` dispatch; the `"local"` arm inserts `"system://"` with `has_detour: false`, so a `detour` on `local`/`fakeip`/`rcode://` is discarded without a diagnostic. `dns.rules[]` with no matcher hits the early `continue`.

Mitigating detail, recorded so the severity is not inflated: in case c1 the user has explicitly written `tls.enabled: false`, so there is no silent downgrade of a TLS-requested outbound (upstream sing-box also ignores the nested objects in that state); the defect is that this violates SPEC §4.2's zero-silent-ignore rule instead of erroring. Case c2 is the most consequential of the four: a rule intended to *block* `example.com` is accepted and the blocking intent is dropped — but it only occurs in a self-contradictory rule (`outbound` + `action:"sniff"`).

---

## 3. Other checks I ran

### Spot-check of the dry-run gate and core guards (source-level, no defects found)
- `crates/singbox-config/src/lib.rs:285-356`: translated `RawConfig` → `raw_to_yaml` → `parse_raw_str` → `load_raw(Capabilities::full())`; every `profile.quarantined` entry and every `Level::Warning` notice becomes `engine_unsupported`; `dry_run_build_outbounds` maps `build_outbound` failures onto the outbound's JSONPath (`.encryption` suffix for VLESS encryption errors). This is a real gate, not a label — the negative-case outputs in VERIFY.md §3 are consistent with it.
- `crates/singbox-config/src/cursor.rs:500-510`: `finish` iterates `self.map.keys()` and pushes `unknown_field` at `join_key(&self.path, key)` for anything not in `consumed`.
- `bins/sing-box/src/main.rs:32-36`: setuid/setgid guard present with exit `FAILURE` before arg parsing.
- Clean-room grep over `crates bins scripts` for `tachyon|sagernet|nekohasekai|xray-rust|sing-box-extended|mihomo|clash-meta|v2ray-core`: **0 matches**.
- Test inventory in tree: `spec_matrix.rs` 18 `#[test]`, `cli_tests.rs` 4 `#[test]` = 22 (matches REPORT.md). I did not re-run `cargo test` (source and binaries unchanged since the verified build; a rebuild would not be evidence about the shipped artifact — `scripts/smoke-test.sh` is the stronger check and I re-ran that).

### Live smoke re-run on the shipped amd64-musl binary — PASS
```text
$ ./scripts/smoke-test.sh ./package/sing-box-v0.1.0-linux-amd64-musl
T4 PASS
T5a PASS: HTTP inbound -> direct 200 OK
T5b PASS: SOCKS5 inbound -> direct 200 OK
T5c PASS: Mixed inbound -> direct 200 OK
T5d PASS: domain rule -> block rejected
T6a PASS: Clash API rejects unauthenticated request with 401
T6b PASS: GET /proxies/proxy now=direct-out all=[direct-out, block-out]
T6c PASS: PUT /proxies/proxy -> block-out blocks traffic
T6d PASS: PUT /proxies/proxy -> direct-out restores 200 OK traffic
T5e PASS: SIGHUP valid reload kept serving
T5f PASS: SIGHUP invalid JSON logged error and kept serving
T5g PASS: SIGTERM exited cleanly with code 0
SMOKE_EXIT=0
```
Also re-checked `version` output line-1 format, `check --json` → `{"ok":true,"errors":[]}` (exit 0), and `format` (2-space, trailing newline, exit 0) on the shipped binary.

---

## 4. Findings

### P0 — none
### P1 — none

### P2

| ID | Area | Finding | Evidence |
|---|---|---|---|
| P2-1 | Security / TLS | `tls.enabled: false` silently ignores `tls.ech.enabled: true` and `tls.utls.enabled: true` (only `tls.reality` checks the parent `enabled`); `apply_tls_to_map` still emits `client-fingerprint`/`ech-opts` next to `"tls": false` | `tls_transport.rs` ech/utls branches vs reality branch; probe `c1` → `OK / EXIT=0` |
| P2-2 | Security / SS | `shadowsocks` `v2ray-plugin` `plugin_opts` forwards arbitrary unknown `k=v` pairs (`_ => opts.insert(...)`), so a typo'd security flag or unsupported option is dropped by Concord silently; `obfs-local` fails closed on the same input | `outbounds.rs:1058-1078`; probe `c6` → `OK / EXIT=0` |
| P2-3 | Routing | `route.rules[]` with `action: "sniff"` silently discards matched fields and `outbound` (and `action: "route"` silently ignores `method`/`sniffer`/`timeout`/`override_destination`); the blocking intent in the repro is lost, sniffer is globally enabled | `route.rs:462-510` (`cur.finish` before `match effective_action`); probe `c2` → `OK / EXIT=0` |
| P2-4 | DNS | `dns.servers[].detour` accepted then discarded for `local` / `fakeip` / `rcode://` servers (`has_detour: false`, resolves locally instead of erroring); `dns.rules[]` with no matcher emits zero rules and zero diagnostics | `dns.rs:228-266`, empty-matcher `continue`; probe `c3` → `OK / EXIT=0` |
| P2-5 | Docs trail | `reports/REPORT.md` and `reports/VERIFY.md` still carry the pre-repack tarball size/hash (`64113646` B, `b55dfccf9db27d9abf3e15265bcf6a831d279f66f4a41055832c4c0e08a76173`) and the old `tar` listing with no `LICENSE`; no addendum records the repack. `package/*.sha256` and the tarball itself are consistent (`46337e19…`), so this is a written-evidence staleness issue, not a packaging-integrity issue | `grep -rn "b55dfccf\|64113646" reports/` → REPORT.md:97,109; VERIFY.md:40; acct2d.log:21 |

### P3

| ID | Area | Finding | Evidence |
|---|---|---|---|
| P3-1 | Docs honesty | README bullet "**Strict JSONPath Diagnostics**: Zero-silent-ignore key-tracking parser" is unqualified while the four silent-ignore P2s above are open in the shipped binary; no "Known issues" pointer to `reports/VERIFY.md` | `README.md:8`; probes c1/c2/c3/c6 |
| P3-2 | Packaging | Repacked tarball's top-level dir and `examples/` are mode `0770` (`drwxrwx--- root/root`) where the pre-repack archive had `0755`; harmless for a single-user extraction, blocks shared/root-extracted reads | `tar -tzvf package/*.tar.gz` |
| P3-3 | Translation | `wireguard` silently ignores extra CIDRs per address family and top-level peer fields when `peers[]` is present instead of `conflict` | `outbounds.rs:1540-1560,1683-1700`; probe `c7` → `OK / EXIT=0` |
| P3-4 | Build hygiene | Release binaries built with `CARGO_PROFILE_RELEASE_LTO=thin` vs SPEC §2.2 `lto = "fat"` (disclosed in REPORT.md:174; `opt-level=3`/`codegen-units=1`/`strip` intact) | REPORT.md:174 |
| P3-5 | Packaging note | `amd64-musl` reports `static-pie linked` and `arm64-musl` `statically linked`; both have `INTERP_COUNT=0` / `NEEDED_COUNT=0`, so the §7.2 invariant is met, only the wording differs per arch | REPORT.md:58,78; VERIFY.md:82,84 |
| P3-6 | Provenance | `concord-openclash/src/concord` has a dirty working tree from concurrent v5 work with no pre-build diff hash saved, so "zero Concord edits during the build" is asserted but not git-provable | VERIFY.md:319-320 |
| P3-7 | Size | Binaries 34-41 MB (Concord engine, jemalloc, static C++); README discloses "not yet size-optimized" — fine for Linux hosts, too large for OpenWrt flash without a strip/size pass | `stat`; README UNVERIFIED block |
| P3-8 | Verification gap | The 4×-target build matrix was built once; no reproducible-build check, and `cargo test` was not re-run by this reviewer (smoke-test re-run instead) | — |

---

## 5. What is genuinely verified (by this review, not just claimed)

1. Package integrity: `SHA256SUMS` 4/4 OK in `package/` and after extraction; tarball sha `46337e19f73068339b27d011019ef839ab7d7369fdf94d14dfe6a357687cf9a7` matches its sidecar; binaries are the same hashes as the verified build.
2. Repack content: `LICENSE` (35,149 B full GPLv3 text) and updated `README.md` (2,795 B, with the UNVERIFIED block) are in the root and in the tarball, byte-identical to the workspace files.
3. Live runtime on the shipped `amd64-musl` binary: `scripts/smoke-test.sh` all PASS (T4, T5a–g, T6a–d), exit 0.
4. Source-level zero-quarantine gate, key-tracking `ObjectCursor::finish`, setuid guard, and clean-room grep all hold.
5. The four verifier P2 repros reproduce on the shipped binary — the findings are real and still open, not stale.

## 6. What remains UNVERIFIED (inherited from SPEC §8.4)

1. Wire interoperability with live remote Xray / sing-box / Hysteria2 / TUIC / WireGuard / Shadowsocks / REALITY / XHTTP / ML-KEM-768 / multiplex servers.
2. TUN / TProxy / Redirect / FakeIP on physical routers (R4S, MT3000) — only config translation + `load_outbound` dry-run proven here.
3. Native ARM64 execution of `arm64-glibc` / `arm64-musl` (no native or QEMU run).
4. 24-72 h RSS / connection-table soak, and jemalloc `LG_PAGE=12` behavior on 4 KiB ARM64 kernels.

## 7. Recommendation

Ship v0.1.0 to the operator bench and internal use as-is (SHIP WITH NOTES). For a v0.1.1 hardening pass, in priority order: close P2-3 and P2-4 (they can silently drop a routing/DNS *restriction*), then P2-1, then P2-2; append a one-paragraph "post-verify repack" addendum to `reports/REPORT.md` and `reports/VERIFY.md` superseding `b55dfccf…` with `46337e19…`; normalize the tarball directory modes back to `0755`; and add a "Known issues" pointer to `README.md`. External redistribution should wait for the v0.1.1 build.
