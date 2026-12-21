# `singbox-rust` v0.2.1 Technical Specification — XHTTP Top-Level & `extra` Tuning Fields

- **Project**: `singbox-rust` (binary: `sing-box`)
- **Version**: `0.2.1` (Drop-in Go `sing-box-extended` XHTTP Compatibility Patch)
- **Author**: `acct1` (Spec Author)
- **Date**: 2026-12-18
- **Workspace**: `~/workspace/singbox-rust/`
- **Engine Asset**: `~/workspace/concord-openclash/src/concord` (read-only Concord engine, `GPL-3.0-or-later` — **zero engine edits required**)
- **Baseline**: [`SPEC.md`](../SPEC.md) (`v0.2.0`)

---

## 1. Field Evidence & v0.2.1 Goal

### 1.1 Field Evidence (v0.2.0 Migration)
During Hermes field migration testing of production Go `sing-box-extended` configurations against `singbox-rust` v0.2.0:
1. `sing-box check` rejected XHTTP transport objects with `unknown_field` on three top-level `snake_case` keys inside `transport`:
   - `x_padding_bytes`
   - `sc_max_each_post_bytes`
   - `sc_min_posts_interval_ms`
2. Manually deleting those three keys resulted in **13/13 migrated configs passing `check`**.
3. Other migrated machines wrap the same settings in Xray-style `transport.extra` using `camelCase`:
   - `extra.xPaddingBytes`
   - `extra.scMaxEachPostBytes`
   - `extra.scMinPostsIntervalMs`
   In v0.2.0, `crates/singbox-config/src/tls_transport.rs` already partially parses the `extra` `camelCase` wrapper on client outbounds (and partially on server inbounds, missing `extra.scMinPostsIntervalMs`), without field-level JSONPath range validation.

### 1.2 v0.2.1 Goal
Make Go `sing-box-extended` configurations carrying these fields pass `sing-box check` and run **UNCHANGED** as a direct drop-in replacement:
1. Accept **both** top-level `snake_case` fields (`x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms`) **and** `extra` `camelCase` wrapper fields (`extra.xPaddingBytes`, `extra.scMaxEachPostBytes`, `extra.scMinPostsIntervalMs`) on **both** client outbounds (`vless`, `vmess`, `trojan` with `transport.type == "xhttp"`) **and** server inbounds (`vless` with `transport.type == "xhttp"`).
2. Enforce **real wire semantics** (never accept-and-ignore):
   - `x_padding_bytes` / `extra.xPaddingBytes`: padding length or inclusive range (e.g. `"100-1000"` or `256`) applied to outbound requests and enforced/emitted on server inbound requests/responses/keepalives.
   - `sc_max_each_post_bytes` / `extra.scMaxEachPostBytes`: maximum bytes per `packet-up` POST chunk enforced on outbound chunking and server inbound upload rejection (`413 Payload Too Large`).
   - `sc_min_posts_interval_ms` / `extra.scMinPostsIntervalMs`: minimum interval in milliseconds between consecutive `packet-up` POSTs enforced on outbound uploads (and strictly validated as a client-only parameter on server inbounds).
3. Perform strict field-level range validation in `crates/singbox-config/src/tls_transport.rs` so invalid values report `ErrorCode::InvalidValue` at the **exact field JSONPath**, preserve unchanged defaults when absent, and fail closed with `ErrorCode::Conflict` when both forms specify differing values.
4. Keep `~/workspace/concord-openclash/src/concord` strictly **read-only** (zero edits).
5. Bump version to **`0.2.1`** across the workspace, build all 4 Linux release binaries (`amd64`/`arm64` × `glibc`/`musl`), and publish the v0.2.1 release tarball and SHA-256 manifests.

---

## 2. Codebase Audit: Current XHTTP Implementation & Exact Semantic Application Sites

An empirical audit of `~/workspace/singbox-rust` and `~/workspace/concord-openclash/src/concord` confirms that **all wire-level runtime semantics for these fields are already implemented in Concord's `concord-transport` crate**; the v0.2.1 gaps are strictly in `singbox-config`'s frontend parsing, validation, and forwarding.

### 2.1 Frontend Audit (`~/workspace/singbox-rust/crates/singbox-config/`)

| Component | Exact Location | Current v0.2.0 Behavior | v0.2.1 Gap |
|---|---|---|---|
| Outbound XHTTP parser | `crates/singbox-config/src/tls_transport.rs:1516-1630` (`parse_xhttp`, called for `vless` at `outbounds.rs:1451`, `vmess` at `:1573`, `trojan` at `:1648`) | Consumes `mode`, `path`, `host`, `headers`, `extra`. Inside `extra` (`:1577-1587`), maps `xPaddingBytes` -> `x-padding-bytes`, `scMaxEachPostBytes` -> `sc-max-each-post-bytes`, `scMinPostsIntervalMs` -> `sc-min-posts-interval-ms` via `opt_str_or_int` without syntax/bound checks. | Top-level `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms` are unconsumed -> `unknown_field` at `:1628`. Bad values in `extra` fail late in `build_outbound` (`lib.rs:498-518`) at coarse path `$.outbounds[i]` instead of exact field JSONPath. |
| Server Inbound XHTTP parser | `crates/singbox-config/src/tls_transport.rs:1105-1173` (`parse_server_xhttp`, called for `vless` at `inbounds.rs:1083`) | Consumes `path`, `host`, `mode`, `extra`. Inside `extra` (`:1142-1151`), maps `xPaddingBytes` -> `x-padding-bytes`, `scMaxEachPostBytes` -> `sc-max-each-post-bytes`, `scStreamUpServerSecs`, `scMaxBufferedPosts` without syntax/bound checks. | Top-level `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms` -> `unknown_field` at `:1171`. `extra.scMinPostsIntervalMs` -> `unknown_field` at `:1168`. Bad values fail late via `profile.inbounds.skipped` (`lib.rs:387-403`) as `engine_unsupported` at coarse path `$.inbounds[i]` instead of `invalid_value` at exact field JSONPath. |
| Non-VLESS server XHTTP guard | `crates/singbox-config/src/tls_transport.rs:1051-1067` (`parse_server_transport`) | Pre-consumes `path`, `host`, `mode`, `extra`, then emits `engine_unsupported` at `$.inbounds[i].transport.type`. | Must also pre-consume `x_padding_bytes`, `sc_max_each_post_bytes`, `sc_min_posts_interval_ms` so non-VLESS inbounds (`vmess`/`trojan`) emit one clean `engine_unsupported` on `type` rather than extra `unknown_field` diagnostics. |
| Cursor integer helper | `crates/singbox-config/src/cursor.rs:293-308` (`opt_str_or_int`) | Accepts any `i64` or `u64` (including negative numbers) or any string verbatim. | Must not be relied upon alone for XHTTP ranges; dedicated XHTTP range parsing/validation must reject negative integers, floats, non-digit tokens, inverted ranges, and out-of-bounds values. |

### 2.2 Concord Engine Audit (`~/workspace/concord-openclash/src/concord`, Read-Only)

Every runtime consumer in Concord has been audited to exact `file:line`:

#### A. Shared Range Types & Defaults
- `crates/common/src/xhttp.rs:25-69`: `Range { min: usize, max: usize }` parses `"n"` or `"min-max"` (trimming whitespace), rejects `max < min`, non-numeric, negative, or multi-hyphen strings; empty string returns `fallback`.
- `crates/common/src/xhttp.rs:73-87`: `NonZeroRange(Range)` rejects `range.max == 0` with `InvalidRange::Zero`.
- `crates/common/src/xhttp.rs:97-98`:
  - `X_PADDING_BYTES = Range::new(100, 1000)`
  - `SC_MAX_EACH_POST_BYTES = Range::fixed(1_000_000)`
- `crates/common/src/xhttp.rs:141-187`: `XhttpServerOptions` defaults `x_padding_bytes: 100..=1000`, `sc_max_each_post_bytes: 1_000_000`, `sc_stream_up_server_secs: 20..=80`, `sc_max_buffered_posts: 30`. **Note**: `XhttpServerOptions` intentionally has **no** `sc_min_posts_interval_ms` field.

#### B. Client Outbound Runtime Pipeline
1. **Config parse**: `crates/config/src/proxy/parse/transport.rs:125,141-142` reads YAML `xhttp-opts`:
   - `x-padding-bytes` -> `XhttpOpts.x_padding_bytes: String`
   - `sc-max-each-post-bytes` -> `XhttpOpts.sc_max_each_post_bytes: String`
   - `sc-min-posts-interval-ms` -> `XhttpOpts.sc_min_posts_interval_ms: String`
2. **Proxy link builder**: `crates/proxy/src/link.rs:660-691` forwards all three verbatim into `concord_transport::XhttpOptions` and calls `XhttpClient::new(...)`.
3. **Settings resolution**: `crates/transport/src/xhttp/config.rs:151-188`:
   - `x_padding_bytes`: `Range::parse(&opts.x_padding_bytes, X_PADDING_BYTES)` (default `100-1000`).
   - `sc_max_each_post_bytes`: `NonZeroRange::parse(&opts.sc_max_each_post_bytes, SC_MAX_EACH_POST_BYTES)` (default `1_000_000`). Also used as fallback for `uplink_chunk_size` when `uplink_chunk_size` is unset and `data_placement` is `body`/`auto` (`:177-182`).
   - `sc_min_posts_interval_ms`: `NonZeroRange::parse(&opts.sc_min_posts_interval_ms, Range::fixed(30))` (default `30` ms).
   - Also cloned into `download-settings` (`crates/transport/src/xhttp/mod.rs:157-163`), so split download GET requests inherit `x_padding_bytes`.
4. **Wire enforcement — `x_padding_bytes`**:
   - `crates/transport/src/xhttp/request.rs:138-163` (`RequestFactory::apply_padding`): draws `length = self.settings.x_padding_bytes.rand()` uniformly in `[min, max]`, calls `padding::generate(method, length)` (`crates/transport/src/xhttp/padding.rs:61-76`), and attaches it to every request (`Referer: https://<host><path>?x_padding=<pad>` by default, or configured obfs placement).
   - Called on **all modes**: `stream_request` (`request.rs:198` — covers `stream-one`, `stream-up` upload, and `GET` download) and `packet_request` (`request.rs:236` — covers every `packet-up` POST).
5. **Wire enforcement — `sc_max_each_post_bytes`**:
   - Applies to **`packet-up` mode** (and `auto` when non-REALITY, which resolves to `Mode::PacketUp` at `config.rs:222`). In `stream-one` and `stream-up`, uploads use a single streaming HTTP body rather than discrete POST chunks, so the field is validated at build time and not used for chunking.
   - `crates/transport/src/xhttp/mod.rs:277-285` (`dial_packet_up`): draws `max_bytes = self.settings.sc_max_each_post_bytes.rand()` per session and passes it to `PacketUp::start`.
   - `crates/transport/src/xhttp/packet_up.rs:179-188` (`PacketUp::poll_write`): `let room = shared.max_bytes.saturating_sub(state.buf.len());` caps every buffered POST payload to `<= max_bytes`, backpressuring callers (`Poll::Pending`) until `upload_loop` drains `state.buf` (`:136-138`) and wakes `shared.space`.
   - **Critical Edge Case Found in Audit**: Concord's `NonZeroRange` only checks `max > 0`, which would allow `"0-100"`. If `dial_packet_up` drew `0`, `PacketUp::poll_write` (`:179-183`) would compute `room = 0` before spawning `upload_loop`, causing an indefinite stall! `singbox-config` MUST therefore require `min >= 1` for `sc_max_each_post_bytes` (§3.2).
6. **Wire enforcement — `sc_min_posts_interval_ms`**:
   - Applies to **`packet-up` mode** (and `auto` -> `PacketUp`). In `stream-one`/`stream-up`, there is only one upload POST stream.
   - `crates/transport/src/xhttp/mod.rs:283` passes `self.settings.sc_min_posts_interval_ms` (`Range`) to `PacketUp::start`.
   - `crates/transport/src/xhttp/packet_up.rs:112-126` (`upload_loop`): before dispatching each numbered POST (while `!closing`), draws `wait = Duration::from_millis(interval.rand() as u64)` and sleeps via `tokio::select! { biased; () = close_wait => {}, () = tokio::time::sleep(wait) => {} }`. On `poll_shutdown`, `close_wait` wakes immediately so trailing buffered bytes flush without waiting out the full interval (matching Xray/mihomo).

#### C. Server Inbound Runtime Pipeline (VLESS XHTTP Only)
1. **Config parse**: `crates/config/src/listener/parse/xhttp.rs:14,32,45-49,62-66` reads YAML `xhttp-config`:
   - `x-padding-bytes` -> `Range::parse(..., 100..=1000)` -> `XhttpServerOptions.x_padding_bytes`
   - `sc-max-each-post-bytes` -> `NonZeroRange::parse(..., 1_000_000)` -> `XhttpServerOptions.sc_max_each_post_bytes`
   - `sc-min-posts-interval-ms` is **not** parsed by `listener/parse/xhttp.rs` (client-only pacing parameter in XHTTP; servers never sleep or reject based on client POST cadence).
2. **Wire enforcement — `x_padding_bytes`**:
   - **Inbound request validation**: `crates/transport/src/xhttp/server/dispatch.rs:154-162` calls `extract_x_padding` (`server/parse.rs:378-402`) and `padding::is_valid(&padding_value, cfg.x_padding_bytes.min(), cfg.x_padding_bytes.max(), &cfg.x_padding_method)` (`padding.rs:78-96`). Out-of-range or missing padding is rejected with HTTP **`400 Bad Request`** (`"invalid xpadding\n"`).
   - **Critical Edge Case Found in Audit**: `padding::is_valid` (`crates/transport/src/xhttp/padding.rs:79-81`) unconditionally returns `false` when `value.is_empty()`. Thus a server configured with `x_padding_bytes: 0` or `"0-0"` would reject 100% of incoming requests! `singbox-config` MUST therefore reject `max == 0` (`0`, `"0"`, `"0-0"`) on server inbound `x_padding_bytes` (§3.2).
   - **Outbound response padding**: `crates/transport/src/xhttp/server/parse.rs:537-563` (`append_response_padding`) draws `cfg.x_padding_bytes.rand()` and emits `X-Padding` (or configured obfs header/cookie) on `OPTIONS`, `StreamOne`, `PacketUp` (`dispatch.rs:134-136`) and `StreamUp`/`Download` (`dispatch.rs:370`).
   - **Stream-up keepalive chunks**: `crates/transport/src/xhttp/server/dispatch.rs:395-429` (`write_keepalive`, invoked from `server/h1.rs:274` and `server/h2.rs:347`) writes periodic padding bytes of length `cfg.x_padding_bytes.rand()`.
3. **Wire enforcement — `sc_max_each_post_bytes`**:
   - Applies to incoming **`packet-up` POSTs** (under `mode: "auto"` or `"packet-up"`):
     - `crates/transport/src/xhttp/server/parse.rs:463,497-499` (`extract_header_cookie_payload`): rejects header + cookie base64 payload exceeding `cfg.sc_max_each_post_bytes.max()` -> HTTP **`413 Payload Too Large`**.
     - `crates/transport/src/xhttp/server/dispatch.rs:215-221` (`classify_packet_up`): computes remaining body budget `limit = cfg.sc_max_each_post_bytes.max() - header_payload.len() - cookie_payload.len()` and rejects declared `Content-Length > limit` -> HTTP **`413 Payload Too Large`**.
     - `crates/transport/src/xhttp/server/dispatch.rs:102-104` (`PacketBody::read_bounded`): enforces streamed/chunked HTTP/1.1 and HTTP/2 body bytes `<= limit` -> HTTP **`413 Payload Too Large`** (`"body too large\n"`).
4. **Server treatment of `sc_min_posts_interval_ms`**:
   - Client-only pacing setting in XHTTP (Xray `splithttp/server.go`, Go `sing-box-extended`, and Concord `XhttpServerOptions` do not throttle incoming POST intervals on the server).
   - In `singbox-config`, `sc_min_posts_interval_ms` and `extra.scMinPostsIntervalMs` on a VLESS server inbound MUST be **accepted and strictly range-validated** (using the exact same validator as client outbound), MUST **NOT** be emitted into Concord's `xhttp-config` map (which has no such key), and when non-empty MUST append an informational notice to `TranslatedConfig.notices` (not a warning, so the zero-warning gate passes).

---

## 3. Schema, Value Types, Bounds, Precedence & Diagnostics

### 3.1 Field Mapping Table

| `sing-box` Top-Level Key (in `transport`) | `extra` Wrapper Key (in `transport.extra`) | Client Outbound (`vless`/`vmess`/`trojan`) -> Concord `xhttp-opts` | Server Inbound (`vless` only) -> Concord `xhttp-config` | Default When Absent / `null` / `""` |
|---|---|---|---|---|
| `x_padding_bytes` | `xPaddingBytes` | `x-padding-bytes` (canonical string) | `x-padding-bytes` (canonical string) | `"100-1000"` (`Range::new(100, 1000)`) |
| `sc_max_each_post_bytes` | `scMaxEachPostBytes` | `sc-max-each-post-bytes` (canonical string) | `sc-max-each-post-bytes` (canonical string) | `"1000000"` (`Range::fixed(1_000_000)`) |
| `sc_min_posts_interval_ms` | `scMinPostsIntervalMs` | `sc-min-posts-interval-ms` (canonical string) | Validated; not emitted to `xhttp-config`; informational notice added to `TranslatedConfig.notices` | `"30"` (`Range::fixed(30)` ms) |

> **Absent / Default Rule**: When a field is omitted, `null`, or an empty/whitespace-only string `""`, `singbox-config` MUST omit the corresponding Concord YAML key so Concord uses its built-in defaults (`100-1000`, `1_000_000`, `30`) — preserving 100% unchanged v0.2.0 behavior.

### 3.2 Accepted Value Types & Range Grammar (Go `sing-box-extended` Compatibility)

In Go `sing-box-extended` (`RangeConfig` in `V2RayXHTTPOptions`), each of the three fields can be serialized in JSON as **either** an integer **or** a string representing a single integer or an inclusive `"min-max"` range.

`singbox-config` MUST implement a dedicated helper (e.g. `parse_xhttp_range` in `crates/singbox-config/src/tls_transport.rs`) accepting:
1. **Omitted / `Value::Null`**: Returns `None` (absent -> default).
2. **JSON integer (`Value::Number(n)`)**:
   - Must be an exact non-negative integer (`n.as_u64()` succeeds; rejects negative integers such as `-1` and floating-point numbers such as `10.5` or `10.0`).
   - Parsed as fixed range `min = val, max = val`.
3. **JSON string (`Value::String(s)`)**:
   - Let `trimmed = s.trim()`. If `trimmed.is_empty()`, return `None` (absent -> default).
   - Either:
     - Single integer `"N"`: non-empty ASCII digits only (`bytes().all(|b| b.is_ascii_digit())`, rejecting `"+100"`, `"-1"`, `"100ms"`, `"1.5"`), parsed as `u64` -> `min = n, max = n`.
     - Range `"MIN-MAX"`: split on single `'-'` (`split_once('-')`); both halves trimmed of ASCII whitespace, each non-empty ASCII digits only (rejecting `"-10"`, `"10-"`, `"1-2-3"`, `"a-b"`), parsed as `u64` -> requires `min <= max`.
4. **Any other JSON type** (`bool`, `array`, `object`): Rejected with `ErrorCode::InvalidValue`.

#### Per-Field Semantic Bounds

| Field | Scope | Valid `[min, max]` Bounds | Canonical Emitted Format | Rationale |
|---|---|---|---|---|
| `x_padding_bytes` / `extra.xPaddingBytes` | Outbound (client) | `0 <= min <= max <= 1_048_576` (1 MiB) | `"{min}"` if `min == max`, else `"{min}-{max}"` | Matches Concord `Range::parse` (0 disables client padding); 1 MiB cap matches Concord `MAX_REQUEST_HEAD` (`1 MiB + 4096`) and prevents OOM. |
| `x_padding_bytes` / `extra.xPaddingBytes` | Inbound (server) | `0 <= min <= max <= 1_048_576` **and `max >= 1`** | `"{min}"` if `min == max`, else `"{min}-{max}"` | Concord `padding::is_valid` (`padding.rs:79-81`) rejects empty padding; rejecting `max == 0` (`0` / `"0-0"`) prevents a dead server listener that returns 400 on every request. |
| `sc_max_each_post_bytes` / `extra.scMaxEachPostBytes` | Outbound & Inbound | **`1 <= min <= max <= 2_147_483_647`** (`i32::MAX`) | `"{min}"` if `min == max`, else `"{min}-{max}"` | `min >= 1` matches Concord `NonZeroRange` AND prevents `"0-N"` drawing `max_bytes = 0` in `dial_packet_up` (`mod.rs:282` / `packet_up.rs:179`), which would deadlock `PacketUp::poll_write`; `i32::MAX` matches Xray/sing-box-extended `int32` `RangeConfig`. |
| `sc_min_posts_interval_ms` / `extra.scMinPostsIntervalMs` | Outbound & Inbound | `0 <= min <= max <= 2_147_483_647` (`i32::MAX`) **and `max >= 1`** | `"{min}"` if `min == max`, else `"{min}-{max}"` | Matches Concord `NonZeroRange::parse` (`config.rs:164-168`), which rejects `0` / `"0"` / `"0-0"` (`InvalidRange::Zero`) while safely allowing `"0-30"` (`packet_up.rs:114` skips sleep when `wait == 0`); `i32::MAX` matches `int32` `RangeConfig`. |

### 3.3 Precedence & Conflict Rule When Both Forms Are Present

To uphold `SPEC.md` §4.2's **zero-silent-ignore** invariant and stay 100% consistent with existing `transport.headers` vs `transport.extra.headers` handling (`crates/singbox-config/src/tls_transport.rs:1554-1563`):

1. **Always parse and validate BOTH sides independently first** so any invalid syntax or out-of-range value on either side reports `ErrorCode::InvalidValue` at its exact JSONPath (`$.outbounds[i].transport.<snake>` or `$.outbounds[i].transport.extra.<camel>`, and likewise `$.inbounds[i]...`).
2. **Only one form present (or one is `null` / `""`)**: Use the present non-empty normalized range.
3. **Both forms present and valid, with EQUAL normalized ranges** (e.g. `x_padding_bytes: "100-1000"` and `extra.xPaddingBytes: " 100 - 1000 "`, or `sc_max_each_post_bytes: 1000000` and `extra.scMaxEachPostBytes: "1000000"`): **PASS** (deduplicated, emitted once).
4. **Both forms present and valid, with DIFFERING normalized ranges** (e.g. `x_padding_bytes: "100-200"` and `extra.xPaddingBytes: "300-400"`): **FAIL CLOSED** with **`ErrorCode::Conflict`** at the `extra` field JSONPath (`$.<scope>.transport.extra.<camelKey>`), e.g.:
   ```text
   [ERROR] conflict at $.outbounds[0].transport.extra.xPaddingBytes: conflicting x_padding_bytes ("100-200") and extra.xPaddingBytes ("300-400")
   ```
   *(Never silently drop or silently overwrite one form with a different value.)*

### 3.4 Invalid Value Diagnostics (Exact JSONPath Contract)

Every malformed or out-of-bounds value MUST fail `sing-box check` (and `sing-box run`) with exit code `1` and `ErrorCode::InvalidValue` at the exact field JSONPath:

| Input Example | Expected `code` | Expected `path` |
|---|---|---|
| `outbounds[0].transport.x_padding_bytes = "1000-100"` | `invalid_value` | `$.outbounds[0].transport.x_padding_bytes` |
| `outbounds[0].transport.x_padding_bytes = -1` or `"-10"` | `invalid_value` | `$.outbounds[0].transport.x_padding_bytes` |
| `outbounds[0].transport.x_padding_bytes = "abc"` or `true` or `12.5` | `invalid_value` | `$.outbounds[0].transport.x_padding_bytes` |
| `outbounds[0].transport.x_padding_bytes = 2000000` (`> 1_048_576`) | `invalid_value` | `$.outbounds[0].transport.x_padding_bytes` |
| `inbounds[0].transport.x_padding_bytes = 0` or `"0-0"` | `invalid_value` | `$.inbounds[0].transport.x_padding_bytes` |
| `outbounds[0].transport.sc_max_each_post_bytes = 0` or `"0"` or `"0-100"` | `invalid_value` | `$.outbounds[0].transport.sc_max_each_post_bytes` |
| `inbounds[0].transport.sc_max_each_post_bytes = 0` or `"500-100"` | `invalid_value` | `$.inbounds[0].transport.sc_max_each_post_bytes` |
| `outbounds[0].transport.sc_min_posts_interval_ms = 0` or `"0-0"` or `-5` | `invalid_value` | `$.outbounds[0].transport.sc_min_posts_interval_ms` |
| `inbounds[0].transport.sc_min_posts_interval_ms = "bad"` or `0` | `invalid_value` | `$.inbounds[0].transport.sc_min_posts_interval_ms` |
| `outbounds[0].transport.extra.xPaddingBytes = "500-100"` | `invalid_value` | `$.outbounds[0].transport.extra.xPaddingBytes` |
| `inbounds[0].transport.extra.scMaxEachPostBytes = 0` | `invalid_value` | `$.inbounds[0].transport.extra.scMaxEachPostBytes` |
| `inbounds[0].transport.extra.scMinPostsIntervalMs = "0"` | `invalid_value` | `$.inbounds[0].transport.extra.scMinPostsIntervalMs` |
| `outbounds[0].transport.x_padding_bytes = "100-200"` + `extra.xPaddingBytes = "300-400"` | `conflict` | `$.outbounds[0].transport.extra.xPaddingBytes` |

---

## 4. Acceptance Criteria & Test Plan (v0.2.1)

All existing v0.1/v0.2 tests (42/42) MUST remain green, plus the following mandatory v0.2.1 acceptance tests:

### 4.1 Config Check & Translation Tests (`crates/singbox-config` + CLI binary)
1. **`V021-T1` — `check` PASS with top-level `snake_case` fields (inbound + outbound)**:
   - Config containing BOTH a `vless` server inbound AND `vless` (plus `vmess`/`trojan`) client outbound using `transport.type == "xhttp"` with top-level `x_padding_bytes` (string range `"100-1000"` and integer `256`), `sc_max_each_post_bytes` (integer `1000000` and string range `"500000-1000000"`), and `sc_min_posts_interval_ms` (integer `30` and string range `"10-50"`).
   - MUST pass `translate_and_validate` AND `sing-box check --json` (`{"ok":true,"errors":[]}`, exit `0`) **unchanged** using the built `sing-box-v0.2.1-linux-amd64-musl` binary.
   - Assert translated Concord `Profile` contains exact `XhttpOpts.{x_padding_bytes, sc_max_each_post_bytes, sc_min_posts_interval_ms}` on the outbound and `XhttpServerOptions.{x_padding_bytes, sc_max_each_post_bytes}` on the server inbound (plus informational notice for server `sc_min_posts_interval_ms`).
2. **`V021-T2` — `check` PASS with `extra` `camelCase` wrapper (inbound + outbound)**:
   - Config using `transport.extra: { "xPaddingBytes": "120-240", "scMaxEachPostBytes": 262144, "scMinPostsIntervalMs": "15-35" }` on both client outbound and VLESS server inbound.
   - MUST pass `translate_and_validate` and `sing-box check --json` with identical Concord `XhttpOpts` / `XhttpServerOptions` output.
3. **`V021-T3` — Dual-form equivalence, conflict, absent defaults, and invalid-value JSONPath tests**:
   - Both forms present with equal normalized value (e.g. `1000000` vs `"1000000"`, `"100-200"` vs `" 100 - 200 "`) -> PASS.
   - Both forms present with differing values -> FAIL with `ErrorCode::Conflict` at `$.<scope>.transport.extra.<camel>`.
   - Absent / `null` / `""` -> PASS, Concord defaults preserved (`x_padding_bytes = 100..=1000`, `sc_max_each_post_bytes = 1_000_000`, `sc_min_posts_interval_ms = 30`).
   - Invalid values across all rows of §3.4 (negative, zero on non-zero fields, `"0-100"` on `sc_max_each_post_bytes`, zero on server `x_padding_bytes`, inverted range, non-numeric, float, bool, overflow) -> FAIL with `ErrorCode::InvalidValue` at the exact field JSONPath.
   - Non-VLESS server inbound (`vmess`/`trojan`) with `transport.type == "xhttp"` + snake_case fields -> single `engine_unsupported` at `$.inbounds[i].transport.type`.

### 4.2 Wire-Level Semantic Unit Tests (Proving Real Execution, Not Accept-and-Ignore)
*(Note: `concord-transport` is already locked in `Cargo.lock` and may be added under `[dev-dependencies]` in `crates/singbox-config/Cargo.toml` for offline in-process wire tests, driving `XhttpClient` / `XhttpServer` directly from `singbox_config::translate_and_validate`'s translated `Profile`!)*

4. **`V021-T4` — Padding length in range (client + server)**:
   - Translate a `sing-box` config with top-level `x_padding_bytes: "120-240"` (and fixed `x_padding_bytes: 180`).
   - Build Concord `XhttpClient` from the translated `XhttpOpts` over an in-memory HTTP/1.1 (`tokio::io::duplex`) request recorder; perform multiple requests and extract `x_padding` from the `Referer` header. Assert EVERY observed padding length is within `120..=240` (and `== 180` for fixed).
   - Build Concord `XhttpServer` from the translated `XhttpServerOptions`; verify:
     - Request with valid padding (`150` bytes) receives `200 OK` with response `X-Padding` header length in `120..=240`.
     - Request with out-of-range padding (`50` bytes or `300` bytes) is rejected with `400 Bad Request` (`invalid xpadding`).
5. **`V021-T5` — POST chunk size `<= sc_max_each_post_bytes` (client + server)**:
   - Translate a `sing-box` config with `mode: "packet-up"` and `sc_max_each_post_bytes: 256` (plus range `"128-256"`), `sc_min_posts_interval_ms: 5`.
   - Write a `1200`-byte payload through the translated `XhttpClient` into the HTTP/1.1 recorder; assert:
     - Multiple numbered `POST` requests (`seq = 0, 1, ...`) are sent (`count >= 5` for fixed `256`).
     - Every `POST` body satisfies `0 < body.len() <= 256`.
     - Concatenating all `POST` bodies in sequence order matches the exact `1200`-byte input.
   - On the translated `XhttpServer` (`sc_max_each_post_bytes: 256`), send a `512`-byte `POST` and assert HTTP `413 Payload Too Large`.
6. **`V021-T6` — Min POST interval honored (timing-tolerant)**:
   - Translate a `sing-box` config with `mode: "packet-up"`, `sc_max_each_post_bytes: 64`, `sc_min_posts_interval_ms: 80`.
   - Write `256` bytes across multiple writes (so `>= 3` POSTs are dispatched **before** calling `shutdown()`, since `shutdown()` intentionally cancels the final sleep to flush).
   - Record monotonic `Instant` timestamps `t[0], t[1], t[2]` as the recorder receives each non-shutdown `POST`.
   - Assert timing-tolerant pacing: each non-shutdown inter-POST interval `t[k] - t[k-1] >= 45ms` (or total span `t[last_non_shutdown] - t[0] >= (N - 1) * 45ms`), proving the `80ms` interval sleep is genuinely active without CI jitter flakiness.

### 4.3 End-to-End Loopback XHTTP Client -> Server Transfer Test
7. **`V021-T7` — Live loopback VLESS-XHTTP client -> server data transfer with padding + chunk + interval limits**:
   - Run `sing-box` (both in Rust integration tests and in `scripts/smoke-test.sh` against the built `amd64-glibc` and `amd64-musl` release binaries) on `127.0.0.1` with ephemeral ports and ephemeral self-signed PEM cert/key:
     - Client side: local `socks`/`http` inbound -> `vless` outbound with `tls: { enabled: true, insecure: true, alpn: ["h2"] }` (or `["http/1.1"]`) and `transport: { "type": "xhttp", "mode": "packet-up", "path": "/xh", "x_padding_bytes": "120-240", "sc_max_each_post_bytes": 512, "sc_min_posts_interval_ms": 15 }`.
     - Server side: `vless` server inbound with matching UUID, TLS cert/key, and `transport: { "type": "xhttp", "mode": "auto", "path": "/xh", "x_padding_bytes": "120-240", "sc_max_each_post_bytes": 512, "sc_min_posts_interval_ms": 15 }` -> `direct` -> local HTTP echo server.
     - Transfer a request body **larger than `512` bytes** (e.g., `2048` bytes, forcing multiple `packet-up` POST chunks) and assert `200 OK` + exact byte-for-byte echoed payload!
   - *(Recommended companion check)*: Confirm a client with mismatched `x_padding_bytes: "10-20"` fails against a server requiring `"120-240"`, proving live server-side padding validation.

---

## 5. Version Bump (`0.2.1`), Build Matrix & Packaging

### 5.1 Version Bump Checklist (`0.2.0` -> `0.2.1`)
Update every version string consistently:
- `Cargo.toml`: `[workspace.package]` `version = "0.2.1"`
- `bins/sing-box/src/cli.rs`: `sing-box version 0.2.1-rust`
- `bins/sing-box/src/rule_set_sync.rs`: `USER_AGENT` `"sing-box/0.2.1-rust"`
- `bins/sing-box/tests/cli_tests.rs`: assert `"sing-box version 0.2.1-rust"`
- `README.md`: title, feature heading, binary filenames (`v0.2.1`), and `UNVERIFIED (v0.2.1)` section (keeping honest cross-impl interop / ARM64 / router / Hysteria2-UDP-sandbox / Tailscale disclosures intact)
- `scripts/build-matrix.sh`: binary output names `sing-box-v0.2.1-linux-*`
- `scripts/smoke-test.sh`: version grep `^sing-box version 0.2.1-rust$` + XHTTP loopback smoke test (`V021-T7`)

### 5.2 4-Binary Release Matrix & Tarball (`~/workspace/singbox-rust/package/`)

| # | Artifact Name | Rust Target Triple | Linkage | Allocator |
|---|---|---|---|---|
| 1 | `sing-box-v0.2.1-linux-amd64-glibc` | `x86_64-unknown-linux-gnu` | Dynamic glibc | System |
| 2 | `sing-box-v0.2.1-linux-amd64-musl` | `x86_64-unknown-linux-musl` | Fully static (`INTERP=0`, `NEEDED=0`) | `jemalloc` (`--features jemalloc`) |
| 3 | `sing-box-v0.2.1-linux-arm64-glibc` | `aarch64-unknown-linux-gnu` | Dynamic glibc | System |
| 4 | `sing-box-v0.2.1-linux-arm64-musl` | `aarch64-unknown-linux-musl` | Fully static (`INTERP=0`, `NEEDED=0`) | `jemalloc` (`--features jemalloc`, `LG_PAGE=12`) |

Plus:
- `package/SHA256SUMS` covering all 4 `v0.2.1` binaries (`sha256sum -c SHA256SUMS` passes 4/4).
- `package/singbox-rust-v0.2.1-linux-release.tar.gz` + `package/singbox-rust-v0.2.1-linux-release.tar.gz.sha256`:
  - Top-level directory `singbox-rust-v0.2.1/` (mode `0755`), bundling `LICENSE` (full GPLv3 text), `README.md`, `SPEC.md`, `SHA256SUMS`, all 4 binaries (mode `0755`, stripped, no setuid), and `examples/` (mode `0755`, including an XHTTP top-level snake_case example or verified existing examples).
- Same build/ELF/jemalloc hygiene gates as v0.2.0 (`AWS_LC_SYS_NO_JITTER_ENTROPY=1`, `--offline`, `JEMALLOC_SYS_WITH_LG_PAGE=12` on `arm64-musl`, `git -C ~/workspace/concord-openclash/src/concord diff` unchanged before and after build).

---

## 6. Out of Scope / Deferred
- Concord engine source (`~/workspace/concord-openclash/src/concord`) remains strictly read-only.
- Unrelated v0.2.0 backlog items from `reports-v02/HERMES.md` (ShadowTLS v2 inbound password check, server REALITY+ECH conflict, `.srs` decoded-output budget, P3 hygiene items) are out of scope for this targeted v0.2.1 XHTTP compatibility patch and remain tracked for v0.2.2+.
- External cross-implementation XHTTP interop against live upstream Go `sing-box-extended` / Xray-core servers over the network remains `UNVERIFIED` until field-tested against remote nodes.
