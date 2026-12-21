# singbox-rust v0.1 MVP Builder Report (`acct2`)

- **Role**: Builder (`acct2`, Gemini)
- **Date**: 2026-12-17
- **Spec**: `~/workspace/singbox-rust/SPEC.md`
- **Engine Asset**: `~/workspace/concord-openclash/src/concord` (read-only)

---

## Progress Log (Crash-Safe Append-Only)

### Step 0: Initialization & Environment Audit
- Status: IN PROGRESS
- Read `SPEC.md`, `~/MEMORY.md`, and Concord `Cargo.toml`.
- Checking Rust toolchains, targets, cross-compilers, and Concord crate APIs.

### Step 1: Concord API & Toolchain Audit Results
- **Concord read-only baseline**: `git -C ~/workspace/concord-openclash/src/concord status --short` recorded before build; zero modifications will be made to Concord.
- **Rust toolchains**: Located under `RUSTUP_HOME=/home/hatch/.rustup`, `CARGO_HOME=/home/hatch/.cargo` (`1.100.0` and `stable` `1.100.1`). Adding `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` to `1.100.0` via `rustup target add` (in progress).
- **C/C++ cross-compilers**:
  - `x86_64-unknown-linux-gnu`: `/usr/bin/gcc`, `/usr/bin/g++` present.
  - `aarch64-unknown-linux-musl`: `/home/hatch/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross/bin/aarch64-linux-musl-{gcc,g++,ar}` present.
  - Provisioning `aarch64-linux-gnu-{gcc,g++}` and `x86_64-linux-musl-cross` in progress.
- **Critical Concord API findings**:
  - `crates/dns/src/resolver.rs:206-210`: `Cache::new` treats `size <= 0` as `DEFAULT_CACHE_SIZE` (cannot disable DNS cache). Therefore `$.dns.disable_cache: true` MUST return explicit `unsupported_field` per `SPEC.md` §5.3 rather than silently caching.
  - `crates/config/src/group.rs:252`: `GroupKind::Select` natively supports `default-selected` in Concord, preserving `outbounds` order while setting Clash API initial `now`.
  - `crates/config/src/dns.rs:664-668`: `dns.respect-rules: true` requires non-empty `proxy-server-nameserver`.
  - `crates/config/src/keys.rs`: `RawConfig::default()` sets `profile.store-selected: true`, `tun.auto-route: true`, `tun.auto-detect-interface: true`, `sniffer.override-destination: true` — translator must explicitly override these to match `sing-box` defaults.

### Step 2: Workspace Scaffold & `singbox-config` Implementation
- Status: IN PROGRESS
- Completed `crates/singbox-config/src/lib.rs`, `bins/sing-box/` (`Cargo.toml`, `build.rs`, `src/{cli,runner,main}.rs`), 5 example configs (`examples/*.json`), unit/integration tests (`crates/singbox-config/tests/spec_matrix.rs`, `bins/sing-box/tests/cli_tests.rs`), and live smoke script (`scripts/smoke-test.sh`).
- Provisioned all 4 cross-compiler toolchains:
  - `x86_64-unknown-linux-gnu`: `/usr/bin/gcc`, `/usr/bin/g++`
  - `x86_64-unknown-linux-musl`: `x86_64-linux-musl-gcc (GCC) 16.2.0`
  - `aarch64-unknown-linux-gnu`: `aarch64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`
  - `aarch64-unknown-linux-musl`: `aarch64-linux-musl-gcc (GCC) 11.2.1 20211120`
- Running initial `cargo check --offline --workspace`.

### Step 3: Automated Tests & Debug Smoke Verification
- Status: DONE
- `cargo test --offline --workspace`: **22/22 passed** (exit `0`, zero warnings in `singbox-config` and `sing-box`):
  - `bins/sing-box/tests/cli_tests.rs`: `4 passed; 0 failed` (`cli_version_output_matches_spec`, `cli_format_stdout_check_and_write`, `cli_check_all_examples_pass` across all 5 `examples/*.json`, `cli_check_negative_json_report_contains_jsonpath_and_code`).
  - `crates/singbox-config/tests/spec_matrix.rs`: `18 passed; 0 failed` (full `T1` negative JSONPath error matrix, `T2` all 14 outbound types parse + `load_raw` + `build_outbound`, `T3a` VLESS Vision+REALITY+uTLS, `T3b` XHTTP all 4 modes + split `downloadSettings` + `stream-one` conflict rejection, `T3c` VLESS ML-KEM-768 encryption, `T3d` multiplex `h2mux`/`smux`/`yamux` + `brutal`, `T3e` DNS+FakeIP+DoH3+detour+inline `rule_set`, `T4` canonical JSON formatter).
- Live smoke test (`./scripts/smoke-test.sh ./target/debug/sing-box`): **ALL PASS** (exit `0`):
  - `T4 PASS` (`version` & `format`), `T5a` HTTP inbound -> direct 200 OK, `T5b` SOCKS5 inbound -> direct 200 OK, `T5c` Mixed inbound -> direct 200 OK, `T5d` domain rule -> block rejected, `T6a` Clash API 401 without secret, `T6b` `GET /proxies/proxy` `now=direct-out`, `T6c` `PUT /proxies/proxy -> block-out` blocks traffic, `T6d` `PUT /proxies/proxy -> direct-out` restores 200 OK, `T5e` SIGHUP valid reload, `T5f` SIGHUP invalid JSON keeps serving, `T5g` SIGTERM exits cleanly with code `0`.

### Step 4: 4-Target Release Build Matrix (`package/`)
- Status: DONE
- **Binary 1/4 (`sing-box-v0.1.0-linux-amd64-glibc`)**: DONE
  - Build: `CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=2 cargo build --offline --release --target x86_64-unknown-linux-gnu -p sing-box` (`Finished release profile [optimized] target(s) in 30m 29s`, exit `0`).
  - Hygiene: `755 39830848 package/sing-box-v0.1.0-linux-amd64-glibc`; SHA256 `cb68ba7d72f1b88bdf80741ebb9c365c522ce99b151f9149a1627911fffb501a`; `file`: `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=429fd0a5ddaafdde98c6ff5afb93de2eda8c7f7f, stripped`; `readelf -l`: `[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]`.
  - Live host smoke (`./scripts/smoke-test.sh ./package/sing-box-v0.1.0-linux-amd64-glibc`): **ALL PASS** (`T4`, `T5a`-`T5g`, `T6a`-`T6d`).
- **Binary 2/4 (`sing-box-v0.1.0-linux-amd64-musl`)**: DONE
  - Toolchain: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `x86_64-linux-musl-gcc (GCC) 16.2.0`, `RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -C link-arg=-static"`, `--features jemalloc`, `CARGO_PROFILE_RELEASE_LTO=thin`, `CARGO_BUILD_JOBS=2`, linked with rustc's `self-contained/libunwind.a` (`cargo rustc --offline --release --target x86_64-unknown-linux-musl -p sing-box --bin sing-box --features jemalloc -- -L native=.../target/musl-unwind-x86_64`, `Finished release profile [optimized] target(s) in 6m 46s`, exit `0`).
  - Hygiene: `755 40725256 package/sing-box-v0.1.0-linux-amd64-musl`; SHA256 `1199608e46932f816c1fc43942fdd3e8045557ba16a0e74c9111b65d898c02c9`.
  - Static musl verification:
    - `file`: `package/sing-box-v0.1.0-linux-amd64-musl: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=be84e4d2cc09e9f7e527a8acc4b6153371cbc67f, stripped`
    - `readelf -l`: `INTERP_COUNT=0`
    - `readelf -d`: `NEEDED_COUNT=0`
    - `ldd`: `statically linked`
  - Version output: `Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)`
  - Live host smoke (`./scripts/smoke-test.sh ./package/sing-box-v0.1.0-linux-amd64-musl`): **ALL PASS** (`T4`, `T5a`-`T5g`, `T6a`-`T6d`).
- **Binary 3/4 (`sing-box-v0.1.0-linux-arm64-glibc`)**: DONE
  - Toolchain: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `aarch64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`, `aarch64-linux-gnu-g++ 13.3.0`.
  - Build: `AWS_LC_SYS_NO_JITTER_ENTROPY=1 CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=1 cargo build --offline --release --target aarch64-unknown-linux-gnu -p sing-box` (`Finished release profile [optimized] target(s) in 44m 29s`, exit `0`).
  - Hygiene: `755 34297120 package/sing-box-v0.1.0-linux-arm64-glibc`; SHA256 `b2a9313d90f2c13b92b5a16bfb4e8f9784e7efd6975bd0ed397a7d70b1b46994`.
  - Dynamic glibc verification:
    - `file`: `package/sing-box-v0.1.0-linux-arm64-glibc: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=60b6391cc57efa4a7f6dc0ee60bfc16ca89e3535, for GNU/Linux 3.7.0, stripped`
    - `readelf -l`: `[Requesting program interpreter: /lib/ld-linux-aarch64.so.1]`
    - `readelf -d`: `NEEDED` `[libstdc++.so.6]`, `[libgcc_s.so.1]`, `[libm.so.6]`, `[libc.so.6]`, `[ld-linux-aarch64.so.1]`
  - Runtime execution: `UNVERIFIED` on native `aarch64` hardware (host is `x86_64`).
- **Binary 4/4 (`sing-box-v0.1.0-linux-arm64-musl`)**: DONE
  - Toolchain: `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `aarch64-linux-musl-gcc (GCC) 11.2.1 20211120` (`/home/hatch/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross/bin`).
  - Build: `AWS_LC_SYS_NO_JITTER_ENTROPY=1 JEMALLOC_SYS_WITH_LG_PAGE=12 CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc CXX_aarch64_unknown_linux_musl=aarch64-linux-musl-g++ AR_aarch64_unknown_linux_musl=aarch64-linux-musl-ar CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl="--sysroot=/home/hatch/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross/aarch64-linux-musl" CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=2 RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -C link-arg=-static -L native=/home/hatch/workspace/singbox-rust/target/musl-unwind-aarch64" cargo build --offline --release --target aarch64-unknown-linux-musl -p sing-box --features jemalloc` (`Finished release profile [optimized] target(s) in 16m 00s`, exit `0`).
  - Hygiene: `755 33580936 package/sing-box-v0.1.0-linux-arm64-musl`; SHA256 `1bc9c4ab656481dd7528983b20556908f147ad0dc7b19038217db06eb60db169`.
  - Static musl verification:
    - `file`: `package/sing-box-v0.1.0-linux-arm64-musl: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped`
    - `readelf -l`: `INTERP_COUNT=0`
    - `readelf -d`: `NEEDED_COUNT=0`
    - `readelf -h`: `Type: EXEC (Executable file)`, `Machine: AArch64`
    - Embedded jemalloc low-RSS conf string verified: `narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false`
    - `tikv-jemalloc-sys` configure log verbatim (`target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/4c947a535e29edf7/run/stdout:249`):
      `CONFIG             : --with-version=5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8 --disable-cxx --enable-doc=no --enable-shared=no --with-malloc-conf=background_thread:false --with-lg-page=12 --with-jemalloc-prefix=_rjem_ --with-private-namespace=_rjem_ --disable-stats --host=aarch64-unknown-linux-musl --build=x86_64-unknown-linux-gnu --prefix=/home/hatch/workspace/singbox-rust/target/aarch64-unknown-linux-musl/release/build/tikv-jemalloc-sys/4c947a535e29edf7/out build_alias=x86_64-unknown-linux-gnu host_alias=aarch64-unknown-linux-musl CC=aarch64-linux-musl-gcc 'CFLAGS=-Os -ffunction-sections -fdata-sections -fPIC -static -Wall' LDFLAGS= CPPFLAGS=`
  - Runtime execution: `UNVERIFIED` on native `aarch64` hardware (host is `x86_64`).

### Step 5: Release Packaging, Integrity Checks & Final Evidence
- Status: DONE
- **Concord read-only rule**: Zero edits made by `acct2` to `~/workspace/concord-openclash/src/concord` (note: that repo already contains unrelated pre-existing working-tree changes from external OpenClash router tasks; `singbox-rust` only consumed Concord crates read-only).
- **Package directory artifacts (`package/`)** — verbatim `stat -c '%a %s %n'`:
```text
755 39830848 package/sing-box-v0.1.0-linux-amd64-glibc
755 40725256 package/sing-box-v0.1.0-linux-amd64-musl
755 34297120 package/sing-box-v0.1.0-linux-arm64-glibc
755 33580936 package/sing-box-v0.1.0-linux-arm64-musl
644 398 package/SHA256SUMS
644 64113646 package/singbox-rust-v0.1.0-linux-release.tar.gz
644 107 package/singbox-rust-v0.1.0-linux-release.tar.gz.sha256
```
- **Verbatim `package/SHA256SUMS`**:
```text
cb68ba7d72f1b88bdf80741ebb9c365c522ce99b151f9149a1627911fffb501a  sing-box-v0.1.0-linux-amd64-glibc
1199608e46932f816c1fc43942fdd3e8045557ba16a0e74c9111b65d898c02c9  sing-box-v0.1.0-linux-amd64-musl
b2a9313d90f2c13b92b5a16bfb4e8f9784e7efd6975bd0ed397a7d70b1b46994  sing-box-v0.1.0-linux-arm64-glibc
1bc9c4ab656481dd7528983b20556908f147ad0dc7b19038217db06eb60db169  sing-box-v0.1.0-linux-arm64-musl
```
- **Verbatim `package/singbox-rust-v0.1.0-linux-release.tar.gz.sha256`**:
```text
b55dfccf9db27d9abf3e15265bcf6a831d279f66f4a41055832c4c0e08a76173  singbox-rust-v0.1.0-linux-release.tar.gz
```
- **Verbatim `sha256sum -c` (both in `package/` and after extracting `singbox-rust-v0.1.0-linux-release.tar.gz`)**:
```text
sing-box-v0.1.0-linux-amd64-glibc: OK
sing-box-v0.1.0-linux-amd64-musl: OK
sing-box-v0.1.0-linux-arm64-glibc: OK
sing-box-v0.1.0-linux-arm64-musl: OK
singbox-rust-v0.1.0-linux-release.tar.gz: OK
```
- **Verbatim `file` across all 4 binaries**:
```text
package/sing-box-v0.1.0-linux-amd64-glibc: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=429fd0a5ddaafdde98c6ff5afb93de2eda8c7f7f, stripped
package/sing-box-v0.1.0-linux-amd64-musl:  ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=be84e4d2cc09e9f7e527a8acc4b6153371cbc67f, stripped
package/sing-box-v0.1.0-linux-arm64-glibc: ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux-aarch64.so.1, BuildID[sha1]=60b6391cc57efa4a7f6dc0ee60bfc16ca89e3535, for GNU/Linux 3.7.0, stripped
package/sing-box-v0.1.0-linux-arm64-musl:  ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, stripped
```
- **Verbatim `readelf -l` / `readelf -d` linkage gate**:
```text
--- package/sing-box-v0.1.0-linux-amd64-glibc ---
INTERP_COUNT=1
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
NEEDED_COUNT=5
--- package/sing-box-v0.1.0-linux-amd64-musl ---
INTERP_COUNT=0
NEEDED_COUNT=0
--- package/sing-box-v0.1.0-linux-arm64-glibc ---
INTERP_COUNT=1
      [Requesting program interpreter: /lib/ld-linux-aarch64.so.1]
NEEDED_COUNT=5
--- package/sing-box-v0.1.0-linux-arm64-musl ---
INTERP_COUNT=0
NEEDED_COUNT=0
```
- **Verbatim `tar -tzvf package/singbox-rust-v0.1.0-linux-release.tar.gz`**:
```text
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
```

---

## Explicitly Unverified Scope (`UNVERIFIED`)

Per `SPEC.md` §8.4, the following items CANNOT be proven by host-only tests and remain **UNVERIFIED (requires external / target hardware testing)**:

1. **Real external proxy servers (`UNVERIFIED`)**: End-to-end wire interoperability against live remote Xray / sing-box / Hysteria2 / TUIC / WireGuard / Shadowsocks / VLESS Vision / REALITY / XHTTP (all 4 modes + `downloadSettings`) / ML-KEM-768 encryption / multiplex servers over the internet. (Only config translation, Concord `load_raw`, and `concord_proxy::build_outbound` dry-run construction were verified locally.)
2. **TUN / TProxy / Redirect on physical routers (`UNVERIFIED`)**: Live kernel packet capture, `auto_route`, `strict_route`, FakeIP DNS hijacking, and iptables/nftables TProxy/Redirect on OpenWrt ARM64 routers (NanoPi R4S, GL-MT3000) or privileged Linux hosts.
3. **Native ARM64 execution (`UNVERIFIED`)**: Executing `sing-box-v0.1.0-linux-arm64-glibc` and `sing-box-v0.1.0-linux-arm64-musl` on real `aarch64` hardware (host is `x86_64`; neither native ARM64 execution nor `qemu-aarch64` emulation was run).
4. **Long-running memory / soak stability (`UNVERIFIED`)**: 24h–72h RSS memory (including `jemalloc` `LG_PAGE=12` behavior on 4 KiB ARM64 kernels) and connection-table stability under production traffic.
5. **Independent verification (`UNVERIFIED` pending `acct3` / Hermes review)**: Independent verifier (`acct3`) audit and Hermes MoA review have not yet been run on this build.

### Known Build Notes & Intentional v0.1 Scope Boundaries
- **LTO setting**: Built with `CARGO_PROFILE_RELEASE_LTO=thin` (overriding `Cargo.toml`'s `lto = "fat"`) to stay within the 7.8 GiB VM RAM envelope during cross-compilation; `opt-level`, `codegen-units = 1`, `strip = true`, and per-crate `opt-level = 3` settings remained active.
- **`concord-tsnet` warning**: `no Go toolchain` warning during build only affects Concord's optional Tailscale outbound (explicitly out of v0.1 MVP scope per `SPEC.md`).
- **Explicitly rejected / non-implemented features**: Per `SPEC.md` §5–§6, unsupported top-level sections (`endpoints`, `certificate`, `services`, `ntp`, etc.), `.srs` binary rule-sets, `dns.disable_cache: true`, `inbounds[].auto_redirect`, `inbounds[].endpoint_independent_nat`, `experimental.clash_api.external_ui_download_url`, unsupported TLS fields (`min_version`, etc.), and Vision+XHTTP / Vision+multiplex conflicts return explicit JSONPath errors rather than being silently ignored.
