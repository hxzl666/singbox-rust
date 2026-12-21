# `singbox-rust` v0.2.1 Independent Verification Report (`acct3`)

- **Role**: Independent Verifier (`acct3`) — read-only audit and direct execution against code and packaged binaries
- **Verdict**: **PASS**
- **Severity Counts**: **P0: 0 | P1: 0 | P2: 0**
- **Date (UTC)**: 2026-12-18
- **Workspace**: `/home/hatch/workspace/singbox-rust`
- **Reference Specs**: `reports-v021/SPEC-v021.md`, `reports-v021/BUILD.md`
- **Code Edits / Deployment**: None (strictly verification only)

---

## Executive Summary

All 6 verification checks passed independently against the source code, Concord engine, cargo test suite, and packaged release binaries:

| # | Check | Status | Notes |
|---|---|---|---|
| 1 | Top-level `snake_case` XHTTP fields (`x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms`) inbound + outbound pass `check` unchanged on `amd64-musl` | **PASS** | `examples/vless-xhttp-snake-case.json` and combined inbound (`vless`) + outbound (`vless`/`vmess`/`trojan`) config both exit `0` (`OK` / `{"ok":true,"errors":[]}`) |
| 2 | `extra: { xPaddingBytes, scMaxEachPostBytes, scMinPostsIntervalMs }` wrapper passes inbound + outbound | **PASS** | Standalone `extra` and dual-form normalized-equal configs pass exit `0`; conflicting dual-form configs fail closed with `conflict` |
| 3 | Wire semantics implemented in real code paths (no accept-and-ignore) | **PASS** | Audited end-to-end across `singbox-config` -> Concord `concord-config`/`concord-proxy`/`concord-transport` + verified live loopback transfer & rejection |
| 4 | Invalid values and conflicts error with exact JSONPath | **PASS** | 26/26 negative/conflict/guard cases tested directly on `amd64-musl` returned exit `1` with exact field JSONPath and `invalid_value`/`conflict`/`engine_unsupported` |
| 5 | Relevant `cargo test` run directly | **PASS** | **50 passed, 0 failed, 0 ignored** (`singbox-config` + `sing-box`); `smoke-test.sh` against `amd64-musl` **PASS** (incl. `V021-T7a`, `V021-T7b`) |
| 6 | 4 release binaries exist, sizes/SHA-256 match `BUILD.md`, version reports `0.2.1` | **PASS** | 4/4 binaries + release tarball verified byte-for-byte; `INTERP=0`/`NEEDED=0` on both `musl` binaries; `0.2.1-rust` confirmed; Concord read-only unchanged |

---

## Check 1 & Check 2: Direct `amd64-musl` Binary `check` Verification (`snake_case` & `extra` Wrapper)

Binary executed directly: `/home/hatch/workspace/singbox-rust/package/sing-box-v0.2.1-linux-amd64-musl`

### 1A. Repository Sample (`examples/vless-xhttp-snake-case.json`, unchanged)

```text
=== repo example  (exit=0) ===
 OK
=== repo example --json (exit=0) ===
{"ok":true,"errors":[]}
```

### 1B. Independent Combined Inbound (`vless`) + Outbounds (`vless`, `vmess`, `trojan`) with Top-Level `snake_case` Fields

Config included:
- VLESS server inbound with `transport.type: "xhttp"`, `x_padding_bytes: "100-1000"`, `sc_max_each_post_bytes: 1000000`, `sc_min_posts_interval_ms: 30`.
- VLESS outbound with `x_padding_bytes: "100-1000"`, `sc_max_each_post_bytes: 1000000`, `sc_min_posts_interval_ms: 30`.
- VMess outbound with `x_padding_bytes: 256`, `sc_max_each_post_bytes: "500000-1000000"`, `sc_min_posts_interval_ms: "10-50"`.
- Trojan outbound with `x_padding_bytes: 0`, `sc_max_each_post_bytes: 65536`, `sc_min_posts_interval_ms: "0-30"`.

Verbatim output:
```text
=== 1a. snake_case inbound+outbound (text) (exit=0) ===
STDERR: OK
=== 1b. snake_case inbound+outbound (json) (exit=0) ===
STDOUT: {"ok":true,"errors":[]}
```

### 2. Independent Combined Inbound (`vless`) + Outbound (`vless`) with `extra` `camelCase` Wrapper & Dual-Form Equivalence

Config 2a/2b used `transport.extra: { "xPaddingBytes": "120-240", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": "15-35" }` on both inbound and outbound.
Config 2c supplied both top-level `snake_case` and `extra` `camelCase` with equal normalized values (e.g., `"100-200"` vs `" 100 - 200 "`, `1000000` vs `"1000000"`).

Verbatim output:
```text
=== 2a. extra wrapper inbound+outbound (text) (exit=0) ===
STDERR: OK
=== 2b. extra wrapper inbound+outbound (json) (exit=0) ===
STDOUT: {"ok":true,"errors":[]}
=== 2c. dual-form equal values (json) (exit=0) ===
STDOUT: {"ok":true,"errors":[]}
```

---

## Check 3: Code Path & Semantic Implementation Audit (No Accept-and-Ignore)

Every field was traced directly in source files across both `singbox-rust` and read-only Concord (`/home/hatch/workspace/concord-openclash/src/concord`):

### 3.1 Frontend Parsing, Validation, Merging & Forwarding (`singbox-config`)

- **Range parser & bounds**:
  - `crates/singbox-config/src/tls_transport.rs:1112-1160`: Defines `XhttpRange`, `CLIENT_X_PADDING_BOUNDS` (`0..=1_048_576`), `SERVER_X_PADDING_BOUNDS` (`min>=0, max>=1, max<=1_048_576`), `SC_MAX_EACH_POST_BYTES_BOUNDS` (`1..=i32::MAX`), `SC_MIN_POSTS_INTERVAL_MS_BOUNDS` (`min>=0, max>=1, max<=i32::MAX`).
  - `crates/singbox-config/src/tls_transport.rs:1162-1281`: `parse_ascii_u64` and `parse_xhttp_range` parse exact non-negative integers (`n.as_u64()`) or ASCII-digit `"N"` / `"MIN-MAX"` strings; reject negatives, floats, booleans, signs (`+`), non-digits, inverted ranges, and out-of-bounds values with `ErrorCode::InvalidValue` at `cur.child_path(key)`.
  - `crates/singbox-config/src/tls_transport.rs:1283-1311`: `merge_xhttp_range` deduplicates equal normalized ranges and fails closed with `ErrorCode::Conflict` at `extra_field_path` when top-level and `extra` differ.
- **Outbound XHTTP forwarding (`vless`, `vmess`, `trojan`)**:
  - Call sites: `crates/singbox-config/src/outbounds.rs:1451` (`vless`, inserted into `xhttp-opts` at `:1507-1510`), `:1573` (`vmess`, `:1606-1609`), `:1648` (`trojan`, `:1670-1673`).
  - `crates/singbox-config/src/tls_transport.rs:1804-1991` (`parse_xhttp`): parses top-level `x_padding_bytes` (`:1838`), `sc_max_each_post_bytes` (`:1839-1844`), `sc_min_posts_interval_ms` (`:1845-1850`), parses `extra.{xPaddingBytes,scMaxEachPostBytes,scMinPostsIntervalMs}` (`:1890-1902`), merges each pair (`:1948-1983`), and emits canonical strings to Concord `xhttp-opts` keys `x-padding-bytes`, `sc-max-each-post-bytes`, `sc-min-posts-interval-ms`.
- **Server Inbound XHTTP forwarding (`vless` only) & non-VLESS guard**:
  - Call site: `crates/singbox-config/src/inbounds.rs:1084-1086`, notices propagated at `:1105-1107`, listener `xhttp-config` applied at `:1133-1135` (`tls_transport.rs:1473-1475`).
  - Non-VLESS guard (`vmess`/`trojan`): `crates/singbox-config/src/tls_transport.rs:1054-1073` pre-consumes `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms`, `extra`, emitting one clean `ErrorCode::EngineUnsupported` at `transport.type`.
  - `crates/singbox-config/src/tls_transport.rs:1313-1461` (`parse_server_xhttp`): parses top-level (`:1348-1360`) and `extra` (`:1380-1392`), merges (`:1420-1457`), emits canonical `x-padding-bytes` (`:1428`) and `sc-max-each-post-bytes` (`:1438-1441`) into `xhttp-config`. For client-only `sc_min_posts_interval_ms` (`:1443-1457`), strictly validates bounds & conflicts, omits from `xhttp-config`, and records an informational notice in `TranslatedConfig.notices` (per `SPEC-v021.md` §2.2.C.4 & §3.1).

### 3.2 Concord Engine Wire Semantics (`~/workspace/concord-openclash/src/concord`)

1. **`x_padding_bytes` (Padding Applied & Enforced)**:
   - Client config -> options -> settings: `crates/config/src/proxy/parse/transport.rs:125` -> `crates/proxy/src/link.rs:666` -> `crates/transport/src/xhttp/config.rs:152-153` (`Range::parse`, default `100..=1000` from `crates/common/src/xhttp.rs:97`), inherited by split download settings at `crates/transport/src/xhttp/mod.rs:148-165`.
   - Client wire application: `crates/transport/src/xhttp/request.rs:138-163` (`RequestFactory::apply_padding`) draws `self.settings.x_padding_bytes.rand()`, generates padding via `crates/transport/src/xhttp/padding.rs:61-76`, and attaches it to every request (`stream_request` at `request.rs:198` and `packet_request` at `request.rs:236`).
   - Server config -> wire enforcement: `crates/config/src/listener/parse/xhttp.rs:14,45-49` -> `crates/transport/src/xhttp/server/dispatch.rs:154-162` validates incoming padding via `padding::is_valid` (`crates/transport/src/xhttp/padding.rs:78-96`), rejecting invalid/out-of-range padding with HTTP `400 Bad Request` (`"invalid xpadding\n"`). Outbound response padding emitted via `append_response_padding` (`crates/transport/src/xhttp/server/parse.rs:537-563`, called at `server/dispatch.rs:134-136,370`); stream-up keepalive padding written at `server/dispatch.rs:395-429`.
2. **`sc_max_each_post_bytes` (POST Chunk Cap Enforced)**:
   - Client config -> options -> settings: `crates/config/src/proxy/parse/transport.rs:141` -> `crates/proxy/src/link.rs:682` -> `crates/transport/src/xhttp/config.rs:159-163` (default `1_000_000`, `crates/common/src/xhttp.rs:98`; also fallback for `uplink_chunk_size` at `config.rs:177-182`).
   - Client wire chunking: `crates/transport/src/xhttp/mod.rs:277-285` (`dial_packet_up`) draws `sc_max_each_post_bytes.rand()` and passes it to `PacketUp::start`; `crates/transport/src/xhttp/packet_up.rs:179-188` (`PacketUp::poll_write`) computes `room = shared.max_bytes.saturating_sub(state.buf.len())` and caps every POST payload `<= max_bytes`, backpressuring until `upload_loop` drains `state.buf` (`:136-138`). Frontend `min >= 1` guard prevents `"0-N"` deadlock.
   - Server wire cap (`413 Payload Too Large`): `crates/config/src/listener/parse/xhttp.rs:32,62-66` -> `crates/transport/src/xhttp/server/parse.rs:463,497-499` (header/cookie payload cap), `crates/transport/src/xhttp/server/dispatch.rs:215-221` (declared `Content-Length` cap), and `server/dispatch.rs:102-104` (`PacketBody::read_bounded` streamed body cap).
3. **`sc_min_posts_interval_ms` (Minimum POST Interval Enforced)**:
   - Client config -> options -> settings: `crates/config/src/proxy/parse/transport.rs:142` -> `crates/proxy/src/link.rs:683` -> `crates/transport/src/xhttp/config.rs:164-168` (`NonZeroRange::parse`, default `30` ms).
   - Client wire pacing: `crates/transport/src/xhttp/mod.rs:283` passes `sc_min_posts_interval_ms` to `PacketUp::start`; `crates/transport/src/xhttp/packet_up.rs:112-126` (`upload_loop`) draws `wait = Duration::from_millis(interval.rand() as u64)` and sleeps via `tokio::time::sleep(wait)` before each non-closing POST.
   - Server side: `crates/common/src/xhttp.rs:141-187` (`XhttpServerOptions`) has no server interval field (client-only XHTTP parameter); `singbox-config` strictly validates syntax/bounds/conflicts and records an informational notice rather than silently ignoring invalid input.

No accept-and-ignore defects found (**P1: 0**).

---

## Check 4: Invalid Values & Conflict Diagnostics (Direct `amd64-musl` Output)

All 26 negative, conflict, and non-VLESS guard cases tested directly on `sing-box-v0.2.1-linux-amd64-musl check --json` returned exit code `1` with exact JSONPath and expected error code:

```text
=== inv1: out x_padding_bytes inverted (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"invalid xhttp range \"1000-100\": min (1000) must not exceed max (100)"}]}
=== inv2: out x_padding_bytes negative int (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"expected a non-negative integer or \"min-max\" range string"}]}
=== inv3: out x_padding_bytes negative str (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"invalid xhttp range \"-10\" (expected integer or \"min-max\")"}]}
=== inv4: out x_padding_bytes non-numeric (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"invalid xhttp range \"abc\" (expected integer or \"min-max\")"}]}
=== inv5: out x_padding_bytes bool (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"expected a non-negative integer or \"min-max\" range string"}]}
=== inv6: out x_padding_bytes float (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"expected a non-negative integer or \"min-max\" range string"}]}
=== inv7: out x_padding_bytes > 1MiB (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"xhttp range \"2000000\" max (2000000) exceeds maximum allowed 1048576"}]}
=== inv8: in x_padding_bytes == 0 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv9: in x_padding_bytes == '0-0' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv10: out sc_max_each_post_bytes == 0 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_max_each_post_bytes","code":"invalid_value","message":"xhttp range \"0\" min (0) must be >= 1"}]}
=== inv11: out sc_max_each_post_bytes == '0-100' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_max_each_post_bytes","code":"invalid_value","message":"xhttp range \"0-100\" min (0) must be >= 1"}]}
=== inv12: in sc_max_each_post_bytes == '500-100' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.sc_max_each_post_bytes","code":"invalid_value","message":"invalid xhttp range \"500-100\": min (500) must not exceed max (100)"}]}
=== inv13: out sc_min_posts_interval_ms == 0 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_min_posts_interval_ms","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv14: out sc_min_posts_interval_ms == '0-0' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_min_posts_interval_ms","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv15: out sc_min_posts_interval_ms == -5 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_min_posts_interval_ms","code":"invalid_value","message":"expected a non-negative integer or \"min-max\" range string"}]}
=== inv16: in sc_min_posts_interval_ms == 'bad' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.sc_min_posts_interval_ms","code":"invalid_value","message":"invalid xhttp range \"bad\" (expected integer or \"min-max\")"}]}
=== inv17: in sc_min_posts_interval_ms == 0 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.sc_min_posts_interval_ms","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv18: out extra.xPaddingBytes inverted (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.extra.xPaddingBytes","code":"invalid_value","message":"invalid xhttp range \"500-100\": min (500) must not exceed max (100)"}]}
=== inv19: in extra.scMaxEachPostBytes == 0 (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.extra.scMaxEachPostBytes","code":"invalid_value","message":"xhttp range \"0\" min (0) must be >= 1"}]}
=== inv20: in extra.scMinPostsIntervalMs == '0' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.extra.scMinPostsIntervalMs","code":"invalid_value","message":"xhttp range \"0\" max (0) must be >= 1"}]}
=== inv21: conflict out x_padding_bytes vs extra (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.extra.xPaddingBytes","code":"conflict","message":"conflicting x_padding_bytes (\"100-200\") and extra.xPaddingBytes (\"300-400\")"}]}
=== inv22: conflict in sc_max_each_post_bytes vs extra (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.extra.scMaxEachPostBytes","code":"conflict","message":"conflicting sc_max_each_post_bytes (\"1000\") and extra.scMaxEachPostBytes (\"2000\")"}]}
=== inv23: out sc_max_each_post_bytes > i32::MAX (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.sc_max_each_post_bytes","code":"invalid_value","message":"xhttp range \"2147483648\" max (2147483648) exceeds maximum allowed 2147483647"}]}
=== inv24: out x_padding_bytes '+100' (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"invalid xhttp range \"+100\" (expected integer or \"min-max\")"}]}
=== inv25: out x_padding_bytes '10.0' float num (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.outbounds[0].transport.x_padding_bytes","code":"invalid_value","message":"expected a non-negative integer or \"min-max\" range string"}]}
=== inv26: non-VLESS (trojan) server inbound xhttp (exit=1) ===
STDOUT: {"ok":false,"errors":[{"path":"$.inbounds[0].transport.type","code":"engine_unsupported","message":"server xhttp transport is only supported on vless inbounds (not trojan)"}]}
```

---

## Check 5: Cargo Tests & Live Smoke Test (Executed Directly)

### 5.1 Cargo Test Run

Command executed:
```bash
RUSTUP_HOME=/home/hatch/.rustup CARGO_HOME=/home/hatch/.cargo PATH="/home/hatch/.cargo/bin:$PATH" \
CARGO_BUILD_JOBS=3 AWS_LC_SYS_NO_JITTER_ENTROPY=1 \
cargo test --offline -p singbox-config -p sing-box
```

Observed results (**50 passed, 0 failed, 0 ignored**, exit `0`):

| Test Target | Passed | Failed | Ignored | Duration |
|---|---:|---:|---:|---:|
| `sing-box` unittests (`src/main.rs`) | 0 | 0 | 0 | 0.00s |
| `sing-box` integration (`tests/cli_tests.rs`) | 6 | 0 | 0 | 0.39s |
| `singbox-config` unittests (`src/lib.rs`) | 6 | 0 | 0 | 0.00s |
| `singbox-config` integration (`tests/spec_matrix.rs`) | 18 | 0 | 0 | 0.01s |
| `singbox-config` integration (`tests/v021_xhttp.rs`) | 6 | 0 | 0 | 0.26s |
| `singbox-config` integration (`tests/v02_matrix.rs`) | 14 | 0 | 0 | 0.03s |
| `singbox-config` doc-tests | 0 | 0 | 0 | 0.00s |
| **Total** | **50** | **0** | **0** | **27s wall** |

Verified by reading `crates/singbox-config/tests/v021_xhttp.rs` and `bins/sing-box/tests/cli_tests.rs` that the new wire-level tests genuinely drive `XhttpClient` and `XhttpServer` over `tokio::io::duplex` (checking `Referer` `x_padding` length, server `400` on out-of-range padding and response `X-Padding`, `packet-up` POST chunk sizes `<= 256` with reassembly, server `413` on oversized POST, monotonic timestamp inter-POST intervals `>= 45ms` for `80ms` config) and live loopback VLESS-XHTTP client->server transfer.

### 5.2 Live Binary Smoke Test (`amd64-musl`)

Executed `./scripts/smoke-test.sh ./package/sing-box-v0.2.1-linux-amd64-musl` directly (exit `0`):
- `T7`, `T8a`, `T8b`, `T8c`, `T8d`, `T9a`, `T9c`, `T10a`, `P1-1`, `T10b`: **PASS** (`T9b` skipped due to sandbox UDP loopback `EPERM`, bind verified).
- `V021-T7a PASS: loopback VLESS-XHTTP (packet-up, 2048B > 512B cap, padding 120-240, interval 15ms) 200 OK + exact echo`
- `V021-T7b PASS: loopback VLESS-XHTTP mismatched padding (10-20 vs 120-240) rejected`

---

## Check 6: Release Binaries, Sizes, SHA-256, ELF Linkage, Version & Concord Integrity

### 6.1 4-Binary Matrix & Tarball (`package/`)

All sizes and SHA-256 hashes were computed independently (`stat` + `sha256sum`) and match `reports-v021/BUILD.md` and `package/SHA256SUMS` 100%:

| Artifact | Size (bytes) | ELF / Linkage (`file` + `readelf`) | SHA-256 (Verified Actual == `BUILD.md`) | Match |
|---|---:|---|---|---|
| `sing-box-v0.2.1-linux-amd64-glibc` | 40,327,296 | x86-64 PIE dynamic (`INTERP=1`, `NEEDED=5`, stripped) | `73ff1d68d329a485e3ac2c3279694857c13e8fa72d53468da2e7f4d3d91178e4` | **EXACT** |
| `sing-box-v0.2.1-linux-amd64-musl` | 41,224,968 | x86-64 static-PIE (`INTERP=0`, `NEEDED=0`, stripped) | `b10bfd275992d92f8d6b0d3f1327982e08ba2d81586e1d5b68db3dc00452a928` | **EXACT** |
| `sing-box-v0.2.1-linux-arm64-glibc` | 34,690,352 | aarch64 PIE dynamic (`INTERP=1`, `NEEDED=5`, stripped) | `919b3b7261ec2b200d9338eb9b69cf8250f6ee79e2c7e86fd50cbf915d250bf8` | **EXACT** |
| `sing-box-v0.2.1-linux-arm64-musl` | 33,990,560 | aarch64 static (`INTERP=0`, `NEEDED=0`, stripped) | `2c030e2dabd2d0c18a20f892bb8323a7bc4872b4dc62f5ba9f12c1307fbdc3e7` | **EXACT** |
| `singbox-rust-v0.2.1-linux-release.tar.gz` | 64,916,925 | `singbox-rust-v0.2.1/` layout, `root/root`, 4 bins + docs + 8 examples | `7a697b6d2901c56e20665744c254ffddfee6794d739e10860fc105e018c96b8e` | **EXACT** |

- `sha256sum -c SHA256SUMS`: **4/4 OK**
- `sha256sum -c singbox-rust-v0.2.1-linux-release.tar.gz.sha256`: **OK**
- Extracted tarball `sha256sum -c SHA256SUMS`: **4/4 OK**
- Verified `sing-box-v0.2.1-linux-amd64-glibc` SHA-256 matches `target/x86_64-unknown-linux-gnu/release/sing-box`, and all production source file mtimes (`<= 15:28:33Z`) precede the earliest binary build (`15:41:21Z`).

### 6.2 Version Output (`0.2.1`)

- `./package/sing-box-v0.2.1-linux-amd64-musl version` (and `--version`):
  ```text
  sing-box version 0.2.1-rust

  Environment: rust 1.100.0 linux/amd64 (x86_64-unknown-linux-musl, musl, jemalloc)
  Engine: concord 0.1.0
  Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_srs,with_server_inbounds
  ```
- `./package/sing-box-v0.2.1-linux-amd64-glibc version` (and `--version`): `sing-box version 0.2.1-rust` (`x86_64-unknown-linux-gnu, glibc, system`).
- `strings` on `sing-box-v0.2.1-linux-arm64-glibc` and `sing-box-v0.2.1-linux-arm64-musl`: both contain `sing-box version 0.2.1-rust`.
- Workspace version strings verified at `0.2.1` in `Cargo.toml:9`, `bins/sing-box/src/cli.rs:295`, `bins/sing-box/src/rule_set_sync.rs:440`, `scripts/build-matrix.sh`, `scripts/smoke-test.sh`, `README.md`.

### 6.3 Concord Read-Only Check

- `/home/hatch/workspace/concord-openclash/src/concord` `HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`
- `git diff | sha256sum`: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56  -` (identical to baseline in `BUILD.md`; zero edits).

---

## Findings

- **P0 (Critical / Blocker)**: 0
- **P1 (Major / Semantic Gap / Accept-and-Ignore)**: 0
- **P2 (Minor)**: 0

---

## Final Verdict

**PASS** — `singbox-rust` v0.2.1 meets all requirements in `reports-v021/SPEC-v021.md`, matches all artifacts in `reports-v021/BUILD.md`, enforces real XHTTP wire semantics with zero accept-and-ignore paths, and passes all 50 cargo tests and live `amd64-musl` smoke checks.
