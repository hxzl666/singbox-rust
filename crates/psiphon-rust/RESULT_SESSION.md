# RESULT_SESSION: Instance Session Wiring + OSSH Security/Protocol Completion

License: GPL-3.0-or-later (this crate and protocol facts/vectors derived from `psiphon-tunnel-core@515c9365`).
No modifications were made to `psiphond-loopback/src/` (upstream read-only) or the three original spike directories (`hermes-scaffold/`, `agy-ossh/`, `agy-russh/`).

## 1. Acceptance Commands and Raw Counts

- `cd psiphon-rust && cargo test --offline` (cargo/rustc 1.100.1)
  - Raw tail line: `test result: ok. 77 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.88s`
  - Doc-tests: `0 passed; 0 failed`
  - Module breakdown (counted from raw output): `config` 9, `golden_vectors` 6, `instance` 21, `ossh` 20, `russh_adapter` 7, `server_entry` 14 (total 77).
- `cd psiphon-rust && cargo build --offline --examples`: passed (exit 0).
- Clippy: the default stable toolchain does not have the clippy component installed; used the installed 1.100.0:
  `rustup run 1.100.0 cargo clippy --offline --all-targets` → **0 warnings / exit 0** (including lib, tests, example).

## 2. Item-by-Item Task Evidence

### 2.1 Instance Session Wiring (Core)

- `InstanceState::Handshaking` added: `src/instance.rs:68-82` (`Handshaking` at `:75`).
- `SessionError` (thiserror, categorized as `InvalidConfig/Io/Ossh/Ssh/Handshake/Stopped/Timeout`; `is_permanent()` identifies permanent config/hostkey errors): `src/instance.rs:114-165`; does not put raw keyword/password/hostkey into error text; test `src/instance.rs:1595` asserts that Debug/Display does not contain hostkey/keyword/password fixtures.
- `InstanceSession`: `src/instance.rs:207-264`; public methods `handshake_response()` `:215`, `negotiated_algorithms()` `:220`, `is_closed()` `:225`, `open_direct_tcpip(host,port)->io::Result<BoxStream>` `:230`, `disconnect()` `:246`; `begin_disconnect` (synchronously sets closed on stop + spawns SSH disconnect if a runtime is present) `:255`.
- Public convenience entry points:
  - `Instance::connect_session(&self, dialer: &dyn TcpDialer) -> Result<Arc<InstanceSession>, SessionError>`: `src/instance.rs:911`;
  - `Instance::open_direct_tcpip(&self, dialer, host, port) -> io::Result<BoxStream>`: `src/instance.rs:923` (reuses a live session if present, rebuilds when closed, does not hold the connect gate to open a channel);
  - `lib.rs` re-exports `InstanceSession`/`SessionError`: `src/lib.rs:41-45`.
- Strict flow (`Inner::connect_session` / `connect_session_gated`: `src/instance.rs:540-699`):
  - Precheck `validate_ossh` + `HostKeyPolicy::from_psiphon_base64` + required propagation/sponsor (missing/invalid returns `InvalidConfig` before dialing, no fabricated defaults): `precheck_session` `:414-474`;
  - `dial_transport` timing (`Instant::now()`, `dial_duration_ms`): `:579-581`;
  - `ObfuscatedSshStream::new_client` (each `ClientConfig::new(keyword)` has no fixed seed, fresh random seed): `:590-593`, `src/ossh.rs:1552`;
  - `PsiphonSshSession::connect_over_stream`: username + JSON payload (fresh random 16B hex SessionId each time, `ClientCapabilities=["server-requests"]`, `SponsorId=config.sponsor_id`): `:596-628`;
  - `psiphon-handshake`: propagation/sponsor from config; `client_version="1"`, `client_platform=std::env::consts::OS`, `client_features=[]`, `client_build_rev="515c9365"`, `network_type="WIFI"`, `relay_protocol="OSSH"`, measured `dial_duration`, `candidate_number="1"`: `:640-655`;
  - `Connected` is set only after handshake succeeds + cache is written in a non-stopped state: `:680-688`; on failure the outer layer returns to `Idle` (`connect_session` `:540-560`), failures during reconnect transition to `Backoff` (`:1048-1058`), and the terminal `Stopped` state is protected by `set_state` (`:300-310`).
- Single-flight / shared session: `connect_gate: tokio::sync::Mutex<()>` `:568`, cached live session reused directly (`cached_live_session` `:348`, filtering closed ones), `store_session` holds the session lock to re-check active/generation `:364-376`, rebuilt on next call after closed.
- Immediate cancellation on `stop()`: `await_with_stop` uses `select!` to listen for `Stopped` on `state_tx` and local timeout (`src/instance.rs:476-506`), used by both dial and handshake; `stop()` clears cache and calls `begin_disconnect`: `Inner::stop` `:396-412`, `Instance::stop` `:1071`; `store_session` checks for stop race and never returns an Ok session. Tests: `connect_session_stop_during_handshake_cancels_promptly` `:1623`, `dial_tcp_stop_during_dial_does_not_return_ok` (no longer relies on release notification) around `:1274`.
- `reset_sessions()` / `link_changed()`: `src/instance.rs:954/965` (clears session and returns to `Idle`, does not revert `Stopped`; test `:1693`).
- `start_reconnect` updated to use full `connect_session`: `src/instance.rs:980-1067`; after success, holds session until `is_closed` or `Stopped`, then waits backoff before reconnecting (sets `backoff = initial_backoff` on success); permanent errors stop retrying, return to `Idle`, and record `last_error()` (read at `:869`). Retains `Weak<Inner>` + `Drop` + atomic generation/abort start/stop; semantics of the 14 existing instance tests preserved and updated in sync. New tests: `start_reconnect_stops_on_permanent_config_error` `:1667`, `start_reconnect_uses_full_connect_session_and_rebuilds_after_close` `:2261`.
- `dial_tcp` semantics unified: retained as a transport-layer primitive; sets `Connecting` (not `Connected`) on success, returns to `Idle` on failure, and returns `BrokenPipe` immediately when stopped; docs `:890-910`; original test `dial_tcp_dials_entry_endpoint_through_injected_dialer` assertion changed from `Connected` to `Connecting` (around `src/instance.rs:1221`) and noted in this file.
- Integration tests:
  - Real russh server (OSSH accept_server + hostkey pin + JSON auth verification) → after reaching auth, handshake is rejected by russh's default global-request handler: `instance_chain_reaches_auth_and_handshake_rejection_not_connected` `:1774`, asserting error is `SessionError::Handshake`, state is not `Connected` (returns to `Idle`), session is not cached, second call re-dials (dial count ≥ 2), and verifying the server receives a 32-char lowercase hex SessionId / `server-requests` / sponsor.
  - Custom raw "none-KEX" mock capable of answering handshake (`#[cfg(test)] set_test_preferred_none` enabled in tests only, `src/instance.rs:1080`; production uses the default russh algorithm set): `instance_connect_session_success_singleflight_and_direct_tcpip_echo` `:2107`, asserting concurrent `connect_session` calls share the same `Arc`, dial count = 1, state is `Connected`, handshake response / negotiated algorithms read back, both `Instance::open_direct_tcpip` and `InstanceSession::open_direct_tcpip` echo, live session is reused without a second dial, rebuilt on next call after disconnect (dial = 2), and stop clears the session with `is_closed()`.
- `examples/loopback_dual.rs` updated to use Instance API: `OutboundConfig` includes sample propagation/sponsor values (`:46-47` constants, `make_config` `:153`), `RealTcpDialer` (`:50`), `connect_session` (`:80`), `Instance::open_direct_tcpip` (`:118`), dual-instance concurrency (`:287-318`), `--kill-first` calls `stop()` on A after A's handshake then runs B echo (`:229-285`), keeps `RESULT=PASS` format and prints no keys. Verified only with `cargo build --examples`; real psiphond run awaits supervisor.

### 2.2 ossh Debug Redaction

- Manual Debug for `ClientConfig`: `src/ossh.rs:1116-1138` (keyword/obfuscator_seed/padding_prng_seed all `<redacted>`/length).
- Manual Debug for `ServerConfig`: `src/ossh.rs:1179-1194` (keyword redacted, remaining fields normal).
- Manual Debug for `ObfuscatedSshStream` (derive removed): `src/ossh.rs:1517-1548` (keyword/padding_prng_seed/preamble redacted; cipher/PRNG inner Debug implementations are also redacted).
- `ClientPrefixConfig`/`ServerPrefixSpec`: `src/ossh.rs:544-581` (shows only spec_name/len, does not output prefix bytes hex); `ClientPreamble`: `:588-600` (wire_bytes redacted); `ParsedClientPreamble`: `:779-800` (obfuscator_seed/extracted_padding_seed redacted); `PsiphonPrng` `:361-370` and `Rc4` `:179-186` were already redacted.
- Unit test `debug_redacts_keyword_seeds_and_wire_preamble`: `src/ossh.rs:3257`, asserting none of the Debug strings contain keyword/seed hex/prefix bytes.

### 2.3 Prefix `<24B` Padding

- Implementation: `pad_prefix_to_min_len` `src/ossh.rs:602-630`; `make_client_preamble_with_seed` / `make_client_preamble_with_seed_and_prefix_seed` `:641-722`; `make_server_preamble` / `make_server_preamble_with_seed` `:732-766`. When shorter than 24B, pads to 24B with a fresh ChaCha20 PRNG following upstream `ApplyPrefix` (consumes one `Int63` before padding to match `regen.NewGenerator`'s RNG consumption; golden 4B verified byte-for-byte), terminator is based on the first 24B after padding; `prefix_len` returns the padded length (24); empty prefix is explicitly treated as no prefix and documented (`:533-543`, `:725-731`). Public API keeps OS CSPRNG; deterministic path is provided by functions taking `prefix_padding_seed`.
- Unit tests: `short_prefix_is_padded_to_24_parseable_and_terminator_matches` `src/ossh.rs:3334` (8B padding, parse read-back of spec_name, C2S/S2C terminator verification, empty prefix behavior); golden 4B `src/golden_vectors.rs:324`.

### 2.4 SeedHistory

- `SeedHistoryConfig`/`SeedHistoryOutcome`/`SeedHistory`: `src/ossh.rs:1223-1395`; defaults `HISTORY_SEED_TTL=24h`, `HISTORY_SEED_MAX_ENTRIES=1_000_000`, `HISTORY_CLIENT_IP_TTL=2min`, `HISTORY_CLIENT_IP_MAX_ENTRIES=10_000` (`:1209-1221`), with zero fields falling back to defaults matching upstream `NewSeedHistory`.
- Semantics: `add_new` / `add_new_at(now, strict_mode, client_ip, seed)` `:1334-1375`; new seed accepted; duplicate same IP rejected in strict mode / accepted in non-strict mode; duplicate different IP rejected; expired/evicted unknown IP record rejected; same seed accepted again after TTL expires; when at capacity, evicts oldest FIFO by insertion time (documented difference from upstream LRU: reads/duplicates do not refresh recency or TTL, `:1268-1290`); internal `Mutex`, thread-safe with `&self`.
- `ServerConfig` adds `seed_history: Option<Arc<SeedHistory>>`, `strict_mode` (default true matching upstream non-DisableStrict), `client_ip`: `:1162-1176` (default `seed_history=None` does not alter existing behavior).
- `accept_server` deduplication check point: after magic check passes and before padding length check, both plain and prefixed paths call `check_seed_history` (`src/ossh.rs:1784-1791`, called at `:1817` and `:1870`); duplicates return the new `ObfuscatorError::DuplicateSeed` (`:118`).
- Unit tests: `seed_history_semantics_ttl_and_capacity` `:3411` (four branches + seed TTL + clientIP TTL + seed/IP capacity eviction), `accept_server_rejects_replayed_seed_plain_and_prefixed` `:3505` (two connections with same seed return `DuplicateSeed` on second, including prefixed), `accept_server_allows_same_ip_duplicate_when_not_strict` `:3563`, `seed_history_is_thread_safe_and_defaults_match_upstream` `:3580`.

### 2.5 Golden Vectors in Unit Tests

- New test file `src/golden_vectors.rs` (GPL header + notes source commit `515c9365` / `vectors.json`), mounted via `#[cfg(test)] mod golden_vectors` in `lib.rs` (`src/lib.rs:38-39`); hardcoded constants were not adjusted to fit the implementation.
- Coverage: Case 1A/1B derive_key + RC4 keystream + sample ciphertext (`:52`, `:98`); PRNG raw stream/sequential calls (uint64/int63/intn/range) + Padding(32,64)/(32,8192) + Salted seeds (`:133`); preamble 3A full 65B wire ciphertext byte-for-byte + parsing + subsequent C2S keystream + server derived seed (`:211`); prefixed 4A 123B full wire bytes (`:269`); prefixed 4B 8B short prefix padding reproducible 118B full wire bytes (`:324`). All 6 passed without modifying any vector.

### 2.6 Opportunistic Fixes

- `exit_identity` unified in both places to include tag: `config.rs:207-220` (`psiphon://<region>/<protocols>/<tag>`), consistent with `Instance::exit_identity` `instance.rs:877-881`; config unit tests synced (`config.rs:243/249`).
- `Cargo.toml` ring comment corrected (not pure-Rust; `ring` compiles C/assembly via `cc`, so the musl toolchain still needs a C compiler): `Cargo.toml:10-15`.
- GPL file headers added: `src/config.rs:1-21`, `src/instance.rs:1-21`, `src/server_entry.rs:1-21`, `src/russh_adapter.rs:1-21` (lib/ossh/golden_vectors already had them).
- `validate_ossh` valid SSH wire public key precheck for hostkey (`russh::keys::parse_public_key_base64`, fixing the CROSS2 P1-4 gap): `src/server_entry.rs:347-370`; fixtures updated to a real valid Ed25519 public key (`SAMPLE_HEX` and hostkey constant at `server_entry.rs:412`, `TEST_HOST_KEY` at `instance.rs:1122` = `AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn`); added test case where valid base64 that is not an SSH wire public key is still rejected (`server_entry.rs` tests `AAAAAAAAAAAAAAAAAAAAAA==` → `InvalidSshHostKey`).

## 3. Not Done / Unverified / Deviation Disclosure

- **Real psiphond loopback dual-instance run still awaits supervisor execution**: this session only completed `cargo build --examples`; no real psiphond/Go process was started, and no claim of verified network testing is made. The handshake parameters used by the example match those already verified in the existing `loopback_dual` (no fabricated protocol values).
- The mock used in the success-path unit test forces `none` KEX/cipher/mac via `#[cfg(test)] set_test_preferred_none` so the raw mock can respond to handshake; compiled into tests only, while the production path uses the default russh algorithm set. The default real encrypted path is covered by the russh-server integration test in 2.1 up to OSSH+hostkey pin+JSON auth+handshake attempt (because russh 0.66.2 server has no custom global-request handler, it asserts handshake rejection rather than success).
- **SeedHistory eviction approximation**: implemented as insertion-order FIFO without refreshing recency or TTL on read/duplicate; upstream uses an LRU cache, so evicted entries under mixed traffic may differ (documented at `src/ossh.rs:1268-1290`).
- **Prefix padding RNG source**: replicates only upstream `ApplyPrefix`'s RNG consumption for literal prefixes (generator draws one `Int63` then `Bytes`), verified byte-for-byte by golden 4B; complex upstream regex transforms that consume extra RNG are not modeled (this crate's API takes concrete prefix bytes).
- `Instance::dial_tcp` state semantics changed from "Connected on success" to "Connecting on success (transport connected only)", and the corresponding original test was updated; any external caller relying on the old semantics needs to be adjusted accordingly.
- `start_reconnect` task is still a bare `tokio::spawn` with no task injection point provided (not requested in this task; retained from SPIKE2_RESULT carry-over record).
- No unit test was added for RSA-2048 hostkey pin (existing unit tests use Ed25519; real psiphond RSA-2048 pin was previously tested in loopback, still requires supervisor re-run to confirm).
- Did not deduplicate duplicate `sha2`/`hmac` dependencies (per instructions risk > benefit; kept `sha2 0.11`, `sha2_10` (package sha2 0.10), and `hmac 0.12` as-is).
- `InstanceSession::disconnect()` inside `stop()` is a best-effort background spawn (only sets the closed flag if no Tokio runtime is present) and does not block synchronous `stop()`.

## 4. Supervisor Independent Re-Run (2026-12-23 CST, after Hermes deepseek implementation)

- Independent re-run of `cargo test --offline`: **77 passed; 0 failed** (Doc-tests 0), matching the implementer's count.
- Real psiphond dual instances (`psiphond-loopback/{a-echo,b-echo}`, AllowBogons=true copy, 19001/19002) + new Instance API example:
  - Concurrent dual instances: `[a] OK endpoint=127.0.0.1:19001 echo_match=true marker=LOOPBACK-A-MARKER-7f3a`; `[b] OK endpoint=127.0.0.1:19002 echo_match=true marker=LOOPBACK-B-MARKER-9c21`; **RESULT=PASS ok=2/2** (kex=mlkem768x25519-sha256, hostkey=rsa-sha2-512, cipher=chacha20-poly1305@openssh.com, handshake tactics=true).
  - `--kill-first`: `stop()` on A after A's handshake, `kill_first: instance_a_stopped=true`, B full echo passed, **RESULT=PASS (a stopped after handshake, b echo verified)**.
- Teardown: psiphond stopped, no listeners on 19001/19002, no leftover processes. The "Real loopback awaiting supervisor" item in Section 3 is now closed; the remaining unverified items (SeedHistory FIFO approximation, ctx.tasks not injected, sha2/hmac not deduplicated) remain unchanged.

## 5. CROSS3 Ember Review Fixes (Hermes deepseek Round 2, 2026-12-22)

Scope: modified only `psiphon-rust/src/{instance.rs,ossh.rs,golden_vectors.rs}` and this file; did not modify `psiphond-loopback/src/` and did not start any real psiphond/production process.

### 5.1 P1-1 Orphaned Tasks During Connect

- Fix: added `CancelSignal`/`CancellableStream` in `src/instance.rs:116-227` (turns cancellation into a `ConnectionAborted` I/O error and wakes pending read/write); `src/instance.rs:838-876` moves `PsiphonSshSession::connect_over_stream` into an abortable `tokio::spawn` task; when `await_with_stop` cancels (stop/timeout/reset), it runs `cancel()` + `abort()` + a bounded 100ms wait for join and wrapper drop (`ABORT_WAIT_TIMEOUT`, `src/instance.rs:348`), ensuring the peer connection closes and russh's internal session task no longer holds the stream. The handshake cancellation path uses the same bounded cleanup (`src/instance.rs:908-917`, also fixing P2-3).
- New test: `connect_session_stop_closes_silent_peer_and_reaps_ssh_connect_task` (`src/instance.rs:1946`) — with a silent peer, returns `Stopped` within 500ms after stop, and the peer socket reads EOF/reset.

### 5.2 P1-2 Bounding `disconnect` While Holding `connect_gate`

- Fix: added local policy constant `DISCONNECT_TIMEOUT = 2s` (`src/instance.rs:345`, documented as non-protocol parameter); `Inner::bounded_disconnect` (`src/instance.rs:518`) wraps all disconnect awaits inside the gate (`src/instance.rs:878,908,914,919`), abandoning on timeout to continue; background disconnect in `InstanceSession::begin_disconnect` also gets the 2s cap (`src/instance.rs:404`). Injectable test timeout/hang hook provided (`src/instance.rs:527-548`).
- New test: `connect_gate_releases_when_cleanup_disconnect_hangs` (`src/instance.rs:2012`) — injects 50ms timeout + never-returning disconnect; first connect returns `Handshake` error rather than hanging, second connect acquires the gate and completes within 3s (no deadlock), asserting 2 dials.

### 5.3 P1-3 `reset_sessions`/`link_changed` Invalidating In-Flight Generations

- Fix: `reset_sessions` (`src/instance.rs:1227`) increments `task.generation` when not `Stopped` before clearing session/returning to `Idle`; public `connect_session` pins a `None` generation to the current generation on entry (`src/instance.rs:740`), so all in-flight checks invalidate by concrete generation; added `SessionError::Reset` (`src/instance.rs:267`, `into_io` maps to BrokenPipe) with `inactive_error` distinguishing `Stopped`/`Reset` (`src/instance.rs:501`); `store_session` and post-handshake checks return `Reset` without caching or setting `Connected`.
- New test: `reset_sessions_during_handshake_invalidates_in_flight_generation` (`src/instance.rs:2279`) — mock server pauses at handshake, releases after reset, asserting `Err(Reset)`, not `Connected`, state `Idle`, and no cached session.

### 5.4 P1-4 State Machine Ownership

- Fix: `dial_inner` (`src/instance.rs:970-1023`) checks for a live cached session on start/success/failure: does not write `Connecting` when a live session exists, does not write `Idle` on failure, and keeps/restores `Connected` on success; `connect_session` outer and in-gate cache fast paths restore `Connected` (`src/instance.rs:759-762,785-787`).
- New test: extended existing `instance_connect_session_success_singleflight_and_direct_tcpip_echo` (around `src/instance.rs:2703`) — after `Connected`, failed `dial_tcp` remains `Connected`, successful `dial_tcp` remains `Connected`, and the cache fast path restores `Connected` after being perturbed to `Idle`.

### 5.5 P1-5 SeedHistory Incremental Purge

- Fix: `src/ossh.rs:1310-1321` adds an insertion-order `VecDeque` queue and monotonic `seq` tombstone marker for each of seeds/client_ips; `purge_expired` (`src/ossh.rs:1410`) only pops expired heads/cleans stale heads in amortized O(1); `insert` (`src/ossh.rs:1454`) performs capacity eviction in O(1) by popping the oldest; duplicate seed enqueues/old IP records compare `seq` to prevent mistakenly deleting new records. Existing semantics unchanged: duplicate seeds still do not refresh TTL/recency and are not enqueued twice; all four existing semantics tests remain green.
- New tests: `seed_history_large_table_incremental_purge_is_fast_and_correct` (`src/ossh.rs:3680`, 100k inserts + IP table eviction + batch TTL expiry, generous 10s timing); `seed_history_capacity_eviction_large_volume_is_amortized` (`src/ossh.rs:3748`, 50k inserts / capacity 1000 FIFO eviction and queue consistency).

### 5.6 Opportunistic P2 Fixes

- P2-6: added `ObfuscatorError::PrefixTooLong(usize)` (`src/ossh.rs:136`); client preamble/`new_client` and server `make_server_preamble_with_seed` return an error for `prefix_bytes.len() > PREFIX_MAX_LENGTH` (`src/ossh.rs:706,777`). New test `prefix_longer_than_max_length_rejected_client_and_server` (`src/ossh.rs:3802`).
- P2-7: `derive_key_digests` exposes `digest_0`/`digest_6000` (`src/ossh.rs:254`); golden 1A/1B add hardcoded `digest_0`/`digest_6000` intermediate values (`src/golden_vectors.rs:68-85,128-145`); added Case 3B (`src/golden_vectors.rs:294`, first64/last32/sha256/post-ks/derived seed of the full 458B preamble, all taken verbatim from `vectors.json`) and vector_set_5 (`src/golden_vectors.rs:470`, C2S fields + S2C 5608B total sha256 and ident padding/KEX/NEWKEYS/post wire fields). set5 is fully reproduced via existing pub APIs (`ClientConfig` with fixed seed + `enable_kex_extra_padding=false`, `ServerConfig` default extra padding), with all values hardcoded from `vectors.json` without accommodating the implementation.
- P2-2: `SessionError::is_permanent` (`src/instance.rs:279`) extended to `InvalidConfig` + `AdapterError::AuthRejected` + `AdapterError::Ssh(russh::Error::UnknownKey)` (the reliable error when `check_server_key` returns false on hostkey pin mismatch); new tests: `permanent_errors_include_hostkey_mismatch_and_auth_rejection` (`src/instance.rs:2111`) and `start_reconnect_stops_on_auth_rejected_and_hostkey_mismatch` (`src/instance.rs:2128`, under a real russh server both permanent error types dial only once, stop reconnect, return state to Idle, and record the error).

### 5.7 Raw Acceptance Counts

- `cd psiphon-rust && cargo test --offline`:
  - Raw tail line: `test result: ok. 87 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.20s`
  - Doc-tests: `0 passed; 0 failed`
  - Module breakdown: `config` 9, `golden_vectors` 8, `instance` 26, `ossh` 23, `russh_adapter` 7, `server_entry` 14 (total 87; +10 tests over previous round).
- `cd psiphon-rust && cargo build --offline --examples`: passed (exit 0).
- `cd psiphon-rust && rustup run 1.100.0 cargo clippy --offline --all-targets`: 0 warnings / exit 0.

## 6. Supervisor Independent Re-Run (After Round 2 P1 Fixes, 2026-12-23 CST)

- Hermes ember read-only review (`../CROSS3_HERMES_EMBER_REVIEW_SESSION.md`): 0 P0, 5 P1 + 10 P2; Hermes deepseek Round 2 fixed all 5 P1 and P2-2/P2-3/P2-6/P2-7 (see Section 5).
- Independent re-run of `cargo test --offline`: **87 passed; 0 failed** (Doc-tests 0); `cargo build --offline --examples` passed.
- Real psiphond dual-instance (a-echo/b-echo) re-run: concurrent **RESULT=PASS ok=2/2** (both echo_match=true, kex=mlkem768x25519-sha256/hostkey=rsa-sha2-512/chacha20-poly1305); `--kill-first` **RESULT=PASS (a stopped after handshake, b echo verified)**.
- Teardown: psiphond stopped, no listeners on 19001/19002. Remaining known items: ctx.tasks injection not done, SeedHistory FIFO approximation, sha2/hmac not deduplicated, remaining P2 items in CROSS3 report; official network admission is not promised, and task injection must still be closed out before merging.
