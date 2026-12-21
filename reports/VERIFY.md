# Independent Verification Report: `singbox-rust` v0.1.0 MVP

- **Verifier**: `acct3` (independent verifier; neither spec author `acct1` nor builder `acct2`)
- **Date**: 2026-12-17
- **Target Workspace**: `/home/hatch/workspace/singbox-rust`
- **Specification**: `/home/hatch/workspace/singbox-rust/SPEC.md`
- **Code / Package Modifications Made by Verifier**: None (read-only audit; only `reports/VERIFY.md` written)
- **Overall Verdict**: **`PASS WITH NOTES`** (**P0: 0, P1: 0, P2: 6, P3: 3**)

---

## Executive Summary

All four release binaries and the release tarball pass checksum integrity (`SHA256SUMS` 4/4 OK, tarball SHA-256 OK, extracted tarball inner `SHA256SUMS` 4/4 OK), ELF architecture/linkage hygiene (both `glibc` binaries dynamically linked against their respective glibc interpreters; both `musl` binaries fully static with `0` `INTERP` and `0` `NEEDED` entries, stripped, mode `0755`, embedded jemalloc low-RSS conf, and verified `--with-lg-page=12` for `arm64-musl`), CLI checks (`version`, `-V`, all 5 `examples/*.json` in text and `--json` modes, multi-error negative JSONPath checks with secret hygiene), and the full live local runtime smoke test (`scripts/smoke-test.sh` `T4`/`T5a–g`/`T6a–d`) on both `amd64-musl` and `amd64-glibc`. Clean-room provenance is clean (zero copied code or references from `tachyon-core`, `sing-box-extended`, `xray-rust`, or upstream Go `sing-box`).

No **P0** or **P1** blockers were found. Six **P2** items are noted for follow-up before external distribution: four reproduced edge-case silent-ignore bugs in config translation, missing `LICENSE`/`COPYING` text for `GPL-3.0-or-later` binary distribution, and `README.md` (bundled in the release tarball) omitting the `SPEC.md` §8.4 `UNVERIFIED` scope and engine caveats.

---

## 1. Checksum & Tarball Integrity (`T7`) — **PASS**

### Verbatim `package/SHA256SUMS` & `sha256sum -c`
```text
$ cat package/SHA256SUMS
cb68ba7d72f1b88bdf80741ebb9c365c522ce99b151f9149a1627911fffb501a  sing-box-v0.1.0-linux-amd64-glibc
1199608e46932f816c1fc43942fdd3e8045557ba16a0e74c9111b65d898c02c9  sing-box-v0.1.0-linux-amd64-musl
b2a9313d90f2c13b92b5a16bfb4e8f9784e7efd6975bd0ed397a7d70b1b46994  sing-box-v0.1.0-linux-arm64-glibc
1bc9c4ab656481dd7528983b20556908f147ad0dc7b19038217db06eb60db169  sing-box-v0.1.0-linux-arm64-musl

$ (cd package && sha256sum -c SHA256SUMS)
sing-box-v0.1.0-linux-amd64-glibc: OK
sing-box-v0.1.0-linux-amd64-musl: OK
sing-box-v0.1.0-linux-arm64-glibc: OK
sing-box-v0.1.0-linux-arm64-musl: OK
```

### Verbatim Tarball Hash & Extracted Archive Verification
```text
$ cat package/singbox-rust-v0.1.0-linux-release.tar.gz.sha256
b55dfccf9db27d9abf3e15265bcf6a831d279f66f4a41055832c4c0e08a76173  singbox-rust-v0.1.0-linux-release.tar.gz

$ (cd package && sha256sum -c singbox-rust-v0.1.0-linux-release.tar.gz.sha256)
singbox-rust-v0.1.0-linux-release.tar.gz: OK

$ tar -tzvf package/singbox-rust-v0.1.0-linux-release.tar.gz
drwxr-xr-x root/root         0 2026-12-17 11:21 singbox-rust-v0.1.0/
-rw-r--r-- root/root     60821 2026-12-17 11:21 singbox-rust-v0.1.0/SPEC.md
-rw-r--r-- root/root      2348 2026-12-17 11:21 singbox-rust-v0.1.0/README.md
-rw-r--r-- root/root       398 2026-12-17 11:21 singbox-rust-v0.1.0/SHA256SUMS
-rwxr-xr-x root/root  33580936 2026-12-17 11:21 singbox-rust-v0.1.0/sing-box-v0.1.0-linux-arm64-musl
-rwxr-xr-x root/root  34297120 2026-12-17 11:21 singbox-rust-v0.1.0/sing-box-v0.1.0-linux-arm64-glibc
-rwxr-xr-x root/root  40725256 2026-12-17 11:21 singbox-rust-v0.1.0/sing-box-v0.1.0-linux-amd64-musl
-rwxr-xr-x root/root  39830848 2026-12-17 11:21 singbox-rust-v0.1.0/sing-box-v0.1.0-linux-amd64-glibc
drwxr-xr-x root/root         0 2026-12-17 11:21 singbox-rust-v0.1.0/examples/
-rw-r--r-- root/root      2051 2026-12-17 11:21 singbox-rust-v0.1.0/examples/vless-xhttp-split.json
-rw-r--r-- root/root      1583 2026-12-17 11:21 singbox-rust-v0.1.0/examples/vless-reality-vision.json
-rw-r--r-- root/root      2181 2026-12-17 11:21 singbox-rust-v0.1.0/examples/vless-mlkem-encryption.json
-rw-r--r-- root/root       751 2026-12-17 11:21 singbox-rust-v0.1.0/examples/minimal-direct.json
-rw-r--r-- root/root      3860 2026-12-17 11:21 singbox-rust-v0.1.0/examples/full-dns-fakeip-tun.json

$ (extracted to temp dir && sha256sum -c SHA256SUMS)
sing-box-v0.1.0-linux-amd64-glibc: OK
sing-box-v0.1.0-linux-amd64-musl: OK
sing-box-v0.1.0-linux-arm64-glibc: OK
sing-box-v0.1.0-linux-arm64-musl: OK
```

---

## 2. ELF Binary Matrix Audit (`file`, `readelf`, `stat`, `jemalloc`) — **PASS**

### Verbatim `stat` & `file`
```text
$ stat -c '%a %u:%g %s %n' package/sing-box-v0.1.0-linux-*
755 0:65534 39830848 sing-box-v0.1.0-linux-amd64-glibc
755 0:65534 40725256 sing-box-v0.1.0-linux-amd64-musl
755 0:65534 34297120 sing-box-v0.1.0-linux-arm64-glibc
755 0:65534 33580936 sing-box-v0.1.0-linux-arm64-musl

$ file package/sing-box-v0.1.0-linux-*
sing-box-v0.1.0-linux-amd64-glibc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=429fd0a5ddaafdde98c6ff5afb93de2eda8c7f7f, stripped
sing-box-v0.1.0-linux-amd64-musl:  ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=be84e4d2cc09e9f7e527a8acc4b6153371cbc67f, stripped
sing-box-v0.1.0-linux-arm64-glibc: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=60b6391cc57efa4a7f6dc0ee60bfc16ca89e3535, for GNU/Linux 3.7.0, stripped
sing-box-v0.1.0-linux-arm64-musl:  ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
```

### Verbatim `readelf -h / -l / -d / -S`
```text
--- sing-box-v0.1.0-linux-amd64-glibc ---
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
INTERP:   INTERP         0x00000000000002e0 0x00000000000002e0 0x00000000000002e0
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
NEEDED:  0x0000000000000001 (NEEDED)             Shared library: [libstdc++.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [ld-linux-x86-64.so.2]
SHDRS_SYMTAB: NONE (stripped)

--- sing-box-v0.1.0-linux-amd64-musl ---
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
INTERP: NONE
NEEDED: NONE
SHDRS_SYMTAB: NONE (stripped)

--- sing-box-v0.1.0-linux-arm64-glibc ---
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           AArch64
INTERP:   INTERP         0x0000000000000270 0x0000000000000270 0x0000000000000270
      [Requesting program interpreter: /lib/ld-linux-aarch64.so.1]
NEEDED:  0x0000000000000001 (NEEDED)             Shared library: [libstdc++.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [ld-linux-aarch64.so.1]
SHDRS_SYMTAB: NONE (stripped)

--- sing-box-v0.1.0-linux-arm64-musl ---
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              EXEC (Executable file)
  Machine:                           AArch64
INTERP: NONE
NEEDED: There is no dynamic section in this file.
SHDRS_SYMTAB: NONE (stripped)
```

### Verbatim `jemalloc` & `LG_PAGE=12` Evidence (`musl` Binaries)
```text
$ strings package/sing-box-v0.1.0-linux-amd64-musl | grep 'narenas:1,dirty_decay_ms:0'
narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false

$ strings package/sing-box-v0.1.0-linux-arm64-musl | grep 'narenas:1,dirty_decay_ms:0'
narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false

$ grep -n 'with-lg-page' target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/4c947a535e29edf7/run/stdout
249:CONFIG             : --with-version=5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8 --disable-cxx --enable-doc=no --enable-shared=no --with-malloc-conf=background_thread:false --with-lg-page=12 --with-jemalloc-prefix=_rjem_ --with-private-namespace=_rjem_ --disable-stats --host=aarch64-unknown-linux-musl --build=x86_64-unknown-linux-gnu ...
```

---

## 3. `amd64-musl` CLI Execution (`version`, All Examples, Negative JSONPath) — **PASS**

### `version` & `-V`
```text
$ ./package/sing-box-v0.1.0-linux-amd64-musl version
sing-box version 0.1.0-rust-mvp

Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
Engine: concord 0.1.0
Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux
EXIT=0
```
`-V` returned identical output and `EXIT=0`. Matches `SPEC.md` §3.2.

### `check` on All 5 Examples (`examples/*.json`, Text and `--json`)
```text
examples/full-dns-fakeip-tun.json   (text):   OK                  EXIT=0
examples/full-dns-fakeip-tun.json   (--json): {"ok":true,"errors":[]}  EXIT=0
examples/minimal-direct.json        (text):   OK                  EXIT=0
examples/minimal-direct.json        (--json): {"ok":true,"errors":[]}  EXIT=0
examples/vless-mlkem-encryption.json(text):   OK                  EXIT=0
examples/vless-mlkem-encryption.json(--json): {"ok":true,"errors":[]}  EXIT=0
examples/vless-reality-vision.json  (text):   OK                  EXIT=0
examples/vless-reality-vision.json  (--json): {"ok":true,"errors":[]}  EXIT=0
examples/vless-xhttp-split.json     (text):   OK                  EXIT=0
examples/vless-xhttp-split.json     (--json): {"ok":true,"errors":[]}  EXIT=0
```

### `check` on Negative Configs (JSONPath Diagnostics & Secret Hygiene)
```text
$ ./package/sing-box-v0.1.0-linux-amd64-musl check -c neg-security.json
[ERROR] unsupported_field at $.endpoints: top-level endpoints section is not supported in v0.1 MVP
[ERROR] engine_unsupported at $.inbounds[0].auto_redirect: tun.auto_redirect is not supported by Concord
[ERROR] engine_unsupported at $.inbounds[0].endpoint_independent_nat: tun.endpoint_independent_nat is not supported by Concord (uses per-flow UDP NAT)
[ERROR] unsupported_field at $.outbounds[0].tls.min_version: tls.min_version is not supported in v0.1 MVP
[ERROR] unsupported_value at $.outbounds[0].tls.utls.fingerprint: unsupported uTLS fingerprint "qq_custom"; supported: chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized, chrome120, firefox120, safari16
[ERROR] conflict at $.outbounds[0].multiplex: VLESS Vision flow cannot be combined with multiplex
[ERROR] unsupported_field at $.experimental.clash_api.external_ui_download_url: remote external UI download is disabled for security in Concord
[ERROR] unknown_field at $.bogus_section: unknown field "bogus_section"
EXIT=1

$ ./package/sing-box-v0.1.0-linux-amd64-musl check -c neg-security.json --json
{"ok":false,"errors":[{"path":"$.endpoints","code":"unsupported_field","message":"top-level endpoints section is not supported in v0.1 MVP"},{"path":"$.inbounds[0].auto_redirect","code":"engine_unsupported","message":"tun.auto_redirect is not supported by Concord"},{"path":"$.inbounds[0].endpoint_independent_nat","code":"engine_unsupported","message":"tun.endpoint_independent_nat is not supported by Concord (uses per-flow UDP NAT)"},{"path":"$.outbounds[0].tls.min_version","code":"unsupported_field","message":"tls.min_version is not supported in v0.1 MVP"},{"path":"$.outbounds[0].tls.utls.fingerprint","code":"unsupported_value","message":"unsupported uTLS fingerprint \"qq_custom\"; supported: chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized, chrome120, firefox120, safari16"},{"path":"$.outbounds[0].multiplex","code":"conflict","message":"VLESS Vision flow cannot be combined with multiplex"},{"path":"$.experimental.clash_api.external_ui_download_url","code":"unsupported_field","message":"remote external UI download is disabled for security in Concord"},{"path":"$.bogus_section","code":"unknown_field","message":"unknown field \"bogus_section\""}]}
EXIT=1

$ ./package/sing-box-v0.1.0-linux-amd64-musl check -c neg-secret-leak.json
[ERROR] invalid_value at $.outbounds[0].uuid: invalid UUID format
EXIT=1

$ ./package/sing-box-v0.1.0-linux-amd64-musl check -c neg-enc.json
[ERROR] invalid_value at $.outbounds[0].encryption: VLESS encryption: empty public keys
EXIT=1

$ ./package/sing-box-v0.1.0-linux-amd64-musl check -c neg-disable-cache.json
[ERROR] unsupported_field at $.dns.disable_cache: dns.disable_cache: true is not supported because Concord's DNS resolver always caches (cache-max-size: 0 uses the default size)
EXIT=1
```
Secret values injected in tests (`SUPER_SECRET_SHOULD_NOT_LEAK_12345`, `NOT_A_VALID_UUID_SECRET_XYZ999`, `BADSECRETKEY12345`) were never echoed in stdout or stderr.

---

## 4. Live Local Runtime Smoke Test (`scripts/smoke-test.sh`) — **PASS**

### Verbatim `amd64-musl` Smoke Output
```text
$ ./scripts/smoke-test.sh ./package/sing-box-v0.1.0-linux-amd64-musl
=== [T4] version & format checks (./package/sing-box-v0.1.0-linux-amd64-musl) ===
sing-box version 0.1.0-rust-mvp

Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
Engine: concord 0.1.0
Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux
T4 PASS
=== [T5] SOCKS5 + HTTP + Mixed inbound -> direct + block + SIGHUP + SIGTERM ===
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
MUSL_SMOKE_EXIT=0
```
`./scripts/smoke-test.sh ./package/sing-box-v0.1.0-linux-amd64-glibc` was also executed and passed identically (`GLIBC_SMOKE_EXIT=0`).

---

## 5. Translation Code Security Audit (Silent-Ignore Review) — **PASS WITH NOTES**

Audited all source modules in `crates/singbox-config/src/{lib,cursor,diag,log,inbounds,dns,route,tls_transport,outbounds,experimental}.rs` and `bins/sing-box/src/{main,cli,runner}.rs`.

### Verified Strong Invariants
- **Key-tracking cursor**: `ObjectCursor::finish` rejects unconsumed keys with `unknown_field` and canonical JSONPath.
- **Dry-run Concord gate** (`crates/singbox-config/src/lib.rs:285-430`): Round-trips translated `RawConfig` via `raw_to_yaml` -> `parse_raw_str` -> `load_raw` (`Capabilities::full()`), converts every `profile.quarantined` entry and every `Level::Warning` notice (`concord_config::Level` verified to have only `{Info, Warning}`) into `engine_unsupported`, and runs `concord_proxy::build_outbound` on every proxy.
- **Setuid guard**: `bins/sing-box/src/main.rs:32-35` exits `1` when `concord_platform::is_setuid_elevated()` is true.
- **Core security fields enforced**: `tls.min_version`, `tls.max_version`, `tls.cipher_suites`, `tls.curve_preferences`, `tls.disable_sni` (non-TUIC), `tls.fragment`, `tls.record_fragment`, `tls.kernel_tx/rx`, `inbounds[].tls` (when `enabled: true`), `tun.auto_redirect`, `tun.endpoint_independent_nat`, `experimental.clash_api.external_ui_download_url`, `dns.disable_cache: true`, VLESS Vision conflicts (`transport`, `multiplex`, missing TLS+encryption), REALITY key/short_id/uTLS prerequisites, and Clash API CORS/secret forwarding.

### Reproduced Silent-Ignore Findings (P2 / P3)
All four P2 edge cases below were empirically reproduced against `./package/sing-box-v0.1.0-linux-amd64-musl check`:

1. **[P2] `tls.enabled: false` silently ignores `tls.ech.enabled: true` and `tls.utls.enabled: true`**
   - **Location**: `crates/singbox-config/src/tls_transport.rs:219-259, 337-390`
   - **Detail**: While `tls.reality.enabled: true` explicitly rejects `!enabled` with `conflict` (lines 284-290), `tls.ech` and `tls.utls` do not check `tls.enabled`. Passing `tls: {"enabled": false, "insecure": true, "ech": {"enabled": true, "config": "AAAA"}, "utls": {"enabled": true, "fingerprint": "chrome"}}` on a VLESS outbound passes `check` and silently dials plaintext TCP without ECH/TLS.
   - **Verbatim repro**:
     ```text
     --- c1: tls.enabled=false + ech + utls + insecure ---
     OK
     EXIT=0
     ```

2. **[P2] Shadowsocks `v2ray-plugin` `plugin_opts` silently accepts arbitrary unknown `k=v` keys**
   - **Location**: `crates/singbox-config/src/outbounds.rs:1058-1078`
   - **Detail**: Unlike `obfs-local` (which rejects unknown keys with `unsupported_value` at lines 1040-1046), `v2ray-plugin` forwards any unknown `k=v` pair (`_ => { opts.insert(...); }`), and Concord's `v2ray-plugin` parser does not reject unknown keys. Typos in security flags (e.g., `skip-cert-verfy=false`) or unsupported options (e.g., `cert=...`) are silently ignored.
   - **Verbatim repro** (`"plugin": "v2ray-plugin", "plugin_opts": "tls;bogus_key=123"`):
     ```text
     --- c6: shadowsocks v2ray-plugin with bogus plugin_opts key ---
     OK
     EXIT=0
     ```

3. **[P2] `route.rules[]` `action: "sniff"` silently ignores match conditions and `outbound` (and cross-action keys)**
   - **Location**: `crates/singbox-config/src/route.rs:462-510`
   - **Detail**: `parse_route_rule` consumes match fields (`inbound`, `domain`, `ip_cidr`, etc.), `outbound`, `method`, `override_destination`, `sniffer`, and `timeout` before matching `effective_action`. On `action: "sniff"`, all match conditions and `outbound` are silently dropped while sniffing is enabled globally across all inbounds. On `action: "route"`, `method`/`sniffer`/`timeout`/`override_destination` are likewise silently ignored.
   - **Verbatim repro** (`{"inbound":["s1"],"domain":["example.com"],"outbound":"block","action":"sniff"}`):
     ```text
     --- c2: route action=sniff with domain+outbound ---
     OK
     EXIT=0
     ```

4. **[P2] `dns.servers[]` `detour` silently ignored on `local`/`fakeip`/`rcode://`; empty-matcher `dns.rules[]` silently dropped**
   - **Location**: `crates/singbox-config/src/dns.rs:228-266, 373-426, 671-724`
   - **Detail**: `detour` is parsed before server type/address dispatch and then ignored for `local` (`system://`), `fakeip`, and `rcode://` servers—so `{"tag":"loc","type":"local","detour":"proxy"}` silently resolves locally instead of failing or detouring. Additionally, a `dns.rules[]` entry with no match conditions (e.g., `{"action":"reject"}`) emits zero rules and zero diagnostics.
   - **Verbatim repro** (`servers: [{"tag":"loc","type":"local","detour":"block"}]`, `rules: [{"action":"reject"}]`):
     ```text
     --- c3: dns local+detour and empty dns reject rule ---
     OK
     EXIT=0
     ```

5. **[P3] WireGuard silently ignores extra CIDRs per family and top-level peer fields when `peers[]` is present**
   - **Location**: `crates/singbox-config/src/outbounds.rs:1540-1560, 1683-1700`
   - **Detail**: If `local_address` contains >1 IPv4 or >1 IPv6 CIDR, subsequent addresses are ignored. If both `peers[]` and top-level `server`/`peer_public_key`/`pre_shared_key` are supplied, top-level peer fields are silently dropped instead of emitting `conflict`.

---

## 6. License Cleanliness & Clean-Room Provenance — **PASS WITH NOTES**

### Clean-Room Source Audit — **PASS**
Grep across `crates/`, `bins/`, `scripts/`, `Cargo.toml`, and `README.md` for `tachyon`, `sagernet`, `nekohasekai`, `xray-rust`, `sing-box-extended`, `mihomo`, `clash-meta`, `v2ray-core`, `gpl`, `copyright`, `spdx`, `copied`, `adapted`, `derived`:
- **Zero** matches in `crates/` and `bins/` source code (only unrelated substrings like `permit_without_stream`, `emit_rule_lines`, `memory_limit`).
- Only `Cargo.toml:12` (`license = "GPL-3.0-or-later"`) and `README.md:3,41` match `GPL`, accurately reflecting Concord's license inheritance.

### GPL-3.0-or-Later Distribution Packaging — **[P2]**
- **Finding**: Neither `/home/hatch/workspace/singbox-rust/` nor `package/singbox-rust-v0.1.0-linux-release.tar.gz` contains a `LICENSE` or `COPYING` file with the GNU GPL v3 license text.
- **Verbatim evidence**:
  ```text
  $ ls -la /home/hatch/workspace/singbox-rust/ | grep -i -E 'licen|copy'
  NO LICENSE/COPYING FILE IN WORKSPACE ROOT

  $ tar -tzf package/singbox-rust-v0.1.0-linux-release.tar.gz | grep -i -E 'licen|copy'
  NO LICENSE/COPYING FILE IN RELEASE TARBALL
  ```
- Under `GPL-3.0-or-later` (§4/§6), distributing the compiled release tarball externally requires accompanying GPLv3 license text (plus corresponding source access). Acceptable for internal local use, must be fixed before any external redistribution.

### Concord Read-Only Check — **[P3]**
- `git -C /home/hatch/workspace/concord-openclash/src/concord status --short` shows a dirty working tree (50 modified + 3 untracked files matching concurrent Concord v5 OpenClash router work such as `crates/controller/src/ui.rs` and `bins/desktop/src/cli.rs`). Note `crates/engine/src/engine.rs` has mtime `2026-12-17 07:35:21 UTC` vs `SPEC.md` `07:28:39 UTC`. Because no pre-build diff hash was recorded before `acct2` began, zero Concord edits during the build window cannot be independently proven from git alone, though no sing-box-specific changes appear in the file list.

---

## 7. `README.md` Honesty vs `SPEC.md` §8.4 `UNVERIFIED` List — **[P2]**

- **Finding**: `reports/REPORT.md` (lines 163-176) honestly lists all four `SPEC.md` §8.4 `UNVERIFIED` categories plus key build notes. However, **`README.md` (42 lines)—which is the user-facing documentation packaged inside `singbox-rust-v0.1.0-linux-release.tar.gz`—omits the `UNVERIFIED` scope completely** and omits key v0.1 limitations/engine fidelity disclosures:
  1. No disclosure that **live external proxy server interoperability** (Xray/sing-box/REALITY/XHTTP/ML-KEM-768/Hy2/TUIC/WG/SS/multiplex) is **UNVERIFIED** (only translation + `load_raw` + `build_outbound` dry-run tested).
  2. No disclosure that **TUN / TProxy / Redirect on physical Linux/OpenWrt routers** (R4S, MT3000) is **UNVERIFIED**.
  3. No disclosure that **native ARM64 execution** (`arm64-glibc`, `arm64-musl`) is **UNVERIFIED** (host is `x86_64`, no native or QEMU run).
  4. No disclosure that **24h–72h memory/soak stability** is **UNVERIFIED**.
  5. No disclosure of `SPEC.md` §6.5 engine fidelity caveat (Concord approximates non-Chrome uTLS fingerprints to Chrome on non-REALITY BoringSSL TLS) or `dns.disable_cache: true` rejection.

---

## 8. Additional Build Notes — **[P3]**

- **LTO override (`P3`)**: `reports/REPORT.md:174` discloses that release binaries were built with `CARGO_PROFILE_RELEASE_LTO=thin` (overriding `Cargo.toml`'s `lto = "fat"` specified in `SPEC.md` §2.2) to fit within the 7.8 GiB VM RAM envelope. Binary size and functionality are unaffected, and `strip = true`, `codegen-units = 1`, and per-crate `opt-level = 3` remained active.
- **`amd64-musl` `file` output wording (`P3`)**: `file` reports `static-pie linked` on `amd64-musl` (and `statically linked` on `arm64-musl`); `readelf` confirms `INTERP=0` and `NEEDED=0` on both, fully meeting the static musl linkage invariant in `SPEC.md` §7.2.

---

## 9. Findings Summary Table

| ID | Severity | Area | Summary |
|---|---|---|---|
| F1 | **P2** | Security / Translation | `tls.enabled: false` silently ignores `tls.ech.enabled: true` and `tls.utls.enabled: true` (`tls_transport.rs:219-259, 337-390`; repro `c1` exit `0`) |
| F2 | **P2** | Security / Translation | Shadowsocks `v2ray-plugin` `plugin_opts` silently accepts unknown `k=v` keys (`outbounds.rs:1058-1078`; repro `c6` exit `0`) |
| F3 | **P2** | Translation | `route.rules[]` `action: "sniff"` silently drops match conditions and `outbound` (and cross-action fields on `route`/`reject`) (`route.rs:462-510`; repro `c2` exit `0`) |
| F4 | **P2** | Translation | `dns.servers[]` silently drops `detour` on `local`/`fakeip`/`rcode://`; empty-matcher `dns.rules[]` silently dropped (`dns.rs:228-266, 373-426, 671-724`; repro `c3` exit `0`) |
| F5 | **P2** | Licensing | No `LICENSE` / `COPYING` (GPLv3 full text) file in repo root or release tarball (`GPL-3.0-or-later` binary distribution requirement) |
| F6 | **P2** | Documentation / Honesty | `README.md` (packaged in tarball) omits `SPEC.md` §8.4 `UNVERIFIED` scope and key caveats (`uTLS` BoringSSL non-REALITY approximation, `dns.disable_cache` rejection) |
| F7 | **P3** | Translation | `wireguard` silently ignores extra CIDRs per family and top-level peer fields when `peers[]` is also present (`outbounds.rs:1540-1560, 1683-1700`) |
| F8 | **P3** | Build Hygiene | Built with `CARGO_PROFILE_RELEASE_LTO=thin` vs `SPEC.md` §2.2 `lto = "fat"` (disclosed in `reports/REPORT.md`); `amd64-musl` is `static-pie linked` (0 `INTERP`, 0 `NEEDED`) |
| F9 | **P3** | Provenance | `concord-openclash/src/concord` working tree is dirty from external v5 OpenClash work without a saved pre-build baseline diff hash |

---

## 10. Explicitly `UNVERIFIED` Scope (Per `SPEC.md` §8.4)

The following items were **NOT** tested and remain **UNVERIFIED** (requiring external servers / physical target hardware):
1. **Live external proxy servers**: End-to-end wire interoperability with remote Xray / sing-box / Hysteria2 / TUIC / WireGuard / Shadowsocks / VLESS Vision / REALITY / XHTTP (`downloadSettings`) / ML-KEM-768 / multiplex servers.
2. **Physical router TUN / TProxy / Redirect**: Live kernel packet capture, `auto_route`, `strict_route`, FakeIP DNS hijacking, and iptables/nftables TProxy/Redirect on OpenWrt ARM64 routers (NanoPi R4S, GL-MT3000) or privileged Linux hosts.
3. **Native ARM64 execution**: Executing `sing-box-v0.1.0-linux-arm64-glibc` and `sing-box-v0.1.0-linux-arm64-musl` on real `aarch64` hardware (not tested natively or under QEMU).
4. **Long-running soak stability**: 24h–72h RSS memory (including jemalloc `LG_PAGE=12` on 4 KiB ARM64 kernels) and connection-table stability under sustained traffic.
