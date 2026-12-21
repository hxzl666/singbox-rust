# `singbox-rust` v0.2.1 Build & Verification Report (`acct2`)

- **Project**: `singbox-rust` (`sing-box` `0.2.1-rust`)
- **Date (UTC)**: 2026-12-18
- **Workspace**: `/home/hatch/workspace/singbox-rust`
- **Build Policy**: `CARGO_BUILD_JOBS=3`, `--offline`, `target/` reused (no `cargo clean`), `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `CARGO_PROFILE_RELEASE_LTO=thin`
- **Deployment**: Not deployed (packaging & local verification only)

---

## 1. Files Changed / Added in v0.2.1

| File | Status | Lines | Purpose |
|---|---|---:|---|
| `Cargo.toml` | Modified | 181 | Workspace version bump `0.2.0` -> `0.2.1` |
| `Cargo.lock` | Modified | 6,166 | Updated lockfile for `0.2.1` and `dev-dependencies` |
| `crates/singbox-config/Cargo.toml` | Modified | 34 | Added offline `dev-dependencies` (`concord-transport`, etc.) for wire-level XHTTP tests |
| `crates/singbox-config/src/tls_transport.rs` | Modified | 2,159 | XHTTP top-level `snake_case` + `extra` `camelCase` range parsing, bounds validation, exact JSONPath diagnostics, conflict detection, and non-VLESS server XHTTP pre-consumption |
| `crates/singbox-config/src/inbounds.rs` | Modified | 2,271 | Propagated server inbound informational notices for `sc_min_posts_interval_ms` / `extra.scMinPostsIntervalMs` |
| `crates/singbox-config/tests/v021_xhttp.rs` | Added | 1,306 | v0.2.1 acceptance & wire-level tests (`V021-T1` through `V021-T6`) |
| `bins/sing-box/Cargo.toml` | Modified | 54 | Dev-dependencies for loopback integration test |
| `bins/sing-box/src/cli.rs` | Modified | 300 | `--version` output bumped to `sing-box version 0.2.1-rust` |
| `bins/sing-box/src/rule_set_sync.rs` | Modified | 495 | `USER_AGENT` bumped to `sing-box/0.2.1-rust` |
| `bins/sing-box/tests/cli_tests.rs` | Modified | 630 | Updated version assertion to `0.2.1-rust` and added `cli_check_v021_xhttp_snake_case_extra_and_errors` + `cli_v021_loopback_vless_xhttp_transfer` (`V021-T7`) |
| `examples/vless-xhttp-snake-case.json` | Added | 49 | Sample VLESS+XHTTP config with top-level `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms` |
| `scripts/build-matrix.sh` | Modified | 84 | Binary output names bumped to `sing-box-v0.2.1-linux-*` |
| `scripts/smoke-test.sh` | Modified | 796 | Version check bumped to `0.2.1-rust` + live loopback `V021-T7a`/`V021-T7b` VLESS-XHTTP checks |
| `README.md` | Modified | 72 | Updated v0.2.1 version, binaries, and disclosures |
| `SPEC.md` | Modified | 724 | Updated specification baseline to v0.2.1 |
| `reports-v021/BUILD.md` | Added | — | This build & verification report |

### Concord Read-Only Compliance (`/home/hatch/workspace/concord-openclash/src/concord`)

- **Edits to Concord**: **0**
- **HEAD (pre-build & post-build)**: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`
- **`git diff | sha256sum` (pre-build & post-build)**: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56  -`

---

## 2. Test Results

Command:
```bash
CARGO_BUILD_JOBS=3 AWS_LC_SYS_NO_JITTER_ENTROPY=1 cargo test --offline -p singbox-config -p sing-box
```

- **Duration**: `13.73s` (`Finished test profile in 7.25s`)
- **Total**: **50 passed, 0 failed, 0 ignored** (all 42 baseline v0.1/v0.2 tests + 8 new v0.2.1 tests)

| Crate / Target | Passed | Failed | Ignored | Duration |
|---|---:|---:|---:|---:|
| `sing-box` unit (`src/main.rs`) | 0 | 0 | 0 | 0.00s |
| `sing-box` integration (`tests/cli_tests.rs`) | 6 | 0 | 0 | 0.57s |
| `singbox-config` unit (`src/lib.rs`) | 6 | 0 | 0 | 0.00s |
| `singbox-config` integration (`tests/spec_matrix.rs`) | 18 | 0 | 0 | 0.07s |
| `singbox-config` integration (`tests/v021_xhttp.rs`) | 6 | 0 | 0 | 0.34s |
| `singbox-config` integration (`tests/v02_matrix.rs`) | 14 | 0 | 0 | 0.11s |
| `singbox-config` doc-tests | 0 | 0 | 0 | 0.00s |
| **Total** | **50** | **0** | **0** | **13.73s wall** |

### Live Binary Smoke Tests (`scripts/smoke-test.sh`)

- `./scripts/smoke-test.sh ./package/sing-box-v0.2.1-linux-amd64-musl`: **PASS** (`T7`, `T8a-d`, `T9a`, `T9c`, `T10a`, `P1-1`, `T10b`, `V021-T7a`, `V021-T7b`; `T9b` skipped due to sandbox UDP loopback restriction, bind verified).
- `./scripts/smoke-test.sh ./package/sing-box-v0.2.1-linux-amd64-glibc`: **PASS** (identical coverage).

---

## 3. Release Binaries, Tarball, SHA-256 & Compile Durations

### 4-Binary Matrix (`package/`)

| Artifact | Target Triple | Linkage / ELF | Allocator | Size (bytes) | Compile Duration | SHA-256 |
|---|---|---|---|---:|---:|---|
| `sing-box-v0.2.1-linux-amd64-glibc` | `x86_64-unknown-linux-gnu` | Dynamic (`INTERP=1`, `NEEDED=5`, stripped) | system | 40,327,296 | Built prior to resume at `2026-12-18T15:41Z`; reused unchanged (verified identical to `target/x86_64-unknown-linux-gnu/release/sing-box`, zero subsequent code edits) | `73ff1d68d329a485e3ac2c3279694857c13e8fa72d53468da2e7f4d3d91178e4` |
| `sing-box-v0.2.1-linux-amd64-musl` | `x86_64-unknown-linux-musl` | Static-PIE (`INTERP=0`, `NEEDED=0`, stripped) | `jemalloc` | 41,224,968 | `7m 21s` cargo / `443s` wall | `b10bfd275992d92f8d6b0d3f1327982e08ba2d81586e1d5b68db3dc00452a928` |
| `sing-box-v0.2.1-linux-arm64-glibc` | `aarch64-unknown-linux-gnu` | Dynamic (`INTERP=1`, `NEEDED=5`, stripped) | system | 34,690,352 | `7m 23s` cargo / `444s` wall | `919b3b7261ec2b200d9338eb9b69cf8250f6ee79e2c7e86fd50cbf915d250bf8` |
| `sing-box-v0.2.1-linux-arm64-musl` | `aarch64-unknown-linux-musl` | Static (`INTERP=0`, `NEEDED=0`, stripped) | `jemalloc` (`LG_PAGE=12`) | 33,990,560 | `6m 13s` cargo / `375s` wall | `2c030e2dabd2d0c18a20f892bb8323a7bc4872b4dc62f5ba9f12c1307fbdc3e7` |

- **Total compile time for resumed 3 targets**: `21m 03s` (`1,262s` sum of target durations).
- **`package/SHA256SUMS`**: `sha256sum -c SHA256SUMS` passed **4/4 OK**.

### Release Tarball (`package/`)

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `singbox-rust-v0.2.1-linux-release.tar.gz` | 64,916,925 | `7a697b6d2901c56e20665744c254ffddfee6794d739e10860fc105e018c96b8e` |
| `singbox-rust-v0.2.1-linux-release.tar.gz.sha256` | 107 | Verifies `singbox-rust-v0.2.1-linux-release.tar.gz: OK` |

Tarball layout verified (`singbox-rust-v0.2.1/` top-level directory, `root/root`, `LICENSE`, `README.md`, `SPEC.md`, `SHA256SUMS`, 4 stripped binaries mode `0755`, and all 8 `examples/*.json`; extracted `sha256sum -c SHA256SUMS` passed **4/4 OK**).

---

## 4. Verbatim Sample Config Verification (`amd64-musl`)

Sample config (`examples/vless-xhttp-snake-case.json`, containing top-level `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms` unchanged):

```text
=== version ===
sing-box version 0.2.1-rust

Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
Engine: concord 0.1.0
Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
=== check examples/vless-xhttp-snake-case.json ===
OK
EXIT=0
=== check --json examples/vless-xhttp-snake-case.json ===
{"ok":true,"errors":[]}
EXIT=0
=== check all examples/*.json ===
examples/full-dns-fakeip-tun.json: {"ok":true,"errors":[]}
examples/minimal-direct.json: {"ok":true,"errors":[]}
examples/outbounds-v02-all.json: {"ok":true,"errors":[]}
examples/server-inbounds-v02.json: {"ok":true,"errors":[]}
examples/vless-mlkem-encryption.json: {"ok":true,"errors":[]}
examples/vless-reality-vision.json: {"ok":true,"errors":[]}
examples/vless-xhttp-snake-case.json: {"ok":true,"errors":[]}
examples/vless-xhttp-split.json: {"ok":true,"errors":[]}
```
