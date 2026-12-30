# Feature gap vs sing-box (assessment 2026-12-28)

**Locked upstream baseline: sing-box v1.14.11** (revision
`dd41fd809165ededc39f55d8017713cc7a223b30`, the interop binary). Fields
that only exist in 1.15+ are unknown fields here; 1.14 deprecations keep
their 1.14 migration semantics. Do not re-baseline against online docs
without updating this lock and `src/compat.rs::UPSTREAM_LOCK`.

**Principles (Clara, 2026-12-28, final):**

1. External backends are optional and must not pollute the default core
   (no Tailscale/gVisor/BoringSSL in the default build).
2. Unimplemented features fail loudly at `check`/`run` — never silently
   dropped, defaulted, or turned into a constant `false`.
3. Approximations are labelled as approximations, never passed off as
   upstream equivalents.
4. A feature counts as done only when it is wired at runtime **and**
   passes interop tests against the locked upstream. Config-field
   coverage and runtime-behaviour coverage are tracked separately.

Status legend: **DONE** = wired + tested; **ERR** = explicit error with
reason; **APPROX** = wired approximation, labelled; **TODO** = not yet,
currently ERR where configurable; **OTHER** = owned by a parallel group
branch (named), not duplicated here.

## P0 (this branch: `feat/feature-gap-p0-20261228`)

| Item | Status | Notes |
|---|---|---|
| Clash API (`experimental.clash_api`) | DONE (subset labelled) | REST `/version /configs(+PATCH mode) /proxies /proxies/{name}(+PUT,+delay) /group /rules /connections /traffic /logs /dns/query /providers/*`, Bearer secret, CORS allowlist, WS upgrade for traffic/logs/connections, static `external_ui` under `/ui/` with traversal guard. No per-connection traffic accounting in kernel yet: `/traffic`/`/connections` report real zeroes/empty, not fabricated numbers. `external_ui_download_url` = ERR. |
| cache_file (`experimental.cache_file`) | DONE | Atomic JSON store (tmp+fsync+rename), `cache_id` namespaces, corrupt file moved aside + empty start, legacy `clash_api.cache_file/cache_id/store_*` migration with conflict errors, selector/mode/FakeIP persistence + restore. On-disk format is this kernel's JSON, not upstream bbolt — point `path` at a dedicated file. `store_dns`/`store_rdrc` = ERR (no DNS response-cache layer yet). |
| DNS QUIC (DoQ, `type: quic`, legacy `quic://`) | WIRED, interop pending | RFC 9250: ALPN `doq`, ID zeroed, length-prefixed stream, default 853, `tls.server_name`/`tls.insecure` wired, other `tls.*` = ERR. Local Quinn server roundtrip test written but `#[ignore]`d: sandbox blocks UDP send even on loopback (EPERM) and public DoQ endpoints are unreachable from it, so per principle 4 this is not DONE until run on a real host (`cargo test -- --ignored dns_quic`). |
| DNS H3 (DoH3, `type: h3`, legacy `h3://`/`http3://`) | WIRED, interop pending | Minimal H3 client over Quinn: control/QPACK streams, POST `/dns-query` default, `path`/`headers` wired (Host header = `:authority`), status/content-type validated. Same UDP-block caveat as DoQ; local-server test `#[ignore]`d. |
| HTTP transport (`transport.type: http`) | DONE | `host` list (random pick, server verify), `path` (V2Ray suffix rule), `method` (default PUT, server verify), `headers` (server echoes), `idle_timeout`/`ping_timeout` → H2 keep-alive (server idle check is new-stream idleness only, labelled approximation). Wire capture-verified vs 1.14.11: TLS = HTTP/2; no TLS = HTTP/1.1 request head + raw stream both ways (nominal chunked header, raw body). Server also accepts h2c preface and chunked-coding requests. Interop both directions, plain + TLS. Unknown transport fields = ERR. |
| VMess `alter_id > 0` | DONE (TCP); UDP untested vs upstream | Legacy protocol client+server, capture-verified vs 1.14.11/sing-vmess: alter-ID chain uses its own salt (`16167dc8-…`, not the cmd-key salt), client auth = HMAC-MD5(AlterId(uuid), ts), header AES-128-CFB keyed by primary UUID. Body securities all wired: `aes-128-cfb` (auto, CFB over `[len][FNV][data]` chunks), `none`/`zero` (raw), `aes-128-gcm`/`chacha20-poly1305` (AEAD chunks, shake128-masked lengths); response header CFB(MD5 key/IV). Inbound `alterId` (camelCase, upstream) and `alter_id` both accepted. Interop both directions for auto, none, aes-128-gcm, chacha20-poly1305 and zero, plus VMess over HTTP transport plain + TLS both directions. UDP cmd=2 chunk-per-datagram wired, not interop-tested. `alter_id=0` AEAD path untouched. |
| Typed AST / no-swallow for experimental | DONE | `src/compat.rs` registry + allowlists; unknown fields (incl. 1.15-only `external_ui_update_interval`) = ERR naming the 1.14 lock. Whole-config unknown-field sweep is group3's scope (OTHER). |
| Tailscale endpoint | ERR | No pure-Rust equivalent; external `tailscaled` only. Not in default core. |
| gVisor / mixed TUN stack | ERR | smoltcp stack is not gVisor-equivalent and is not claimed as such; `stack: system` only. |
| Chrome QUIC parrot (`disable_chrome_parrot`) | ERR / warn | Explicit `false` (parrot requested) = ERR. Absent (upstream 1.14 default-on) = loud one-time warning + plain Quinn QUIC, never claimed as Chrome; set `true` to acknowledge. Absence is not an error only to avoid breaking existing configs — flagged for Clara's call. |

## Focus items (Clara 2026-12-28)

| Item | Status | Notes |
|---|---|---|
| HY2 Brutal | WIRED (hy2 group merged) | Brutal CC + CC-RX negotiation + window tuning in `src/quic_proto.rs`, see `docs/hysteria2-brutal.md`. No-bandwidth/auto falls back to Quinn BBR (labelled experimental there). |
| HY2 Port Hopping | APPROX (wired, local-tested) | Outbound `server_ports` (range list, `2080:3000` or `2080-3000`, string or array; `server_port` ignored/optional when set), `hop_interval` (default `30s`), `hop_interval_max` (1.14, random interval in `[hop_interval, hop_interval_max]`) wired via `HopSocket` in `src/quic_proto.rs`: random initial port, destination port rewritten per hop, incoming source port rewritten back to the initial peer port (upstream udphop `ReadFrom` semantics) so quinn sees no path migration. Inbound non-zero values loud-fail (outbound-only), explicit zero values accepted. Approximations: `hop_interval` below 5s clamped to 5s (mihomo floor); EPERM connected-peer fallback cache capped at 8 peers on hopping clients. Unit + loopback integration (userspace DNAT forwarder, salamander obfs) tested; upstream sing-box interop and real DNAT/REDIRECT server pending. |
| HY2 Masquerade | APPROX (wired, local-tested) | Inbound `masquerade` (`file://`, `http://`/`https://`, and object `file`/`proxy`/`string` modes) wired in `src/quic_proto.rs` for HTTP/3 responses when auth fails; outbound `masquerade` remains rejected. Approximations labelled: `file` mode is Unix-only at serve startup / runtime prepare (startup-pinned directory fd + `openat`/`O_NOFOLLOW` to prevent symlink TOCTOU; non-Unix rejects `file` masquerade with a loud error while offline `check`/`validate` remains cross-platform shape-only), serves `index.html` or 404 without directory listing (64 MiB file cap); `proxy` mode speaks HTTP/1.1 upstream (TCP or `tokio-rustls` + `webpki-roots`, 2 MiB req / 64 MiB resp caps). Unit + loopback QUIC tested; upstream interop pending. |
| Vision `0x02` (CommandPaddingDirect) | DONE (pre-existing) | Implemented in proto_vless_trojan/tls_util incl. REALITY receive-side unwrap; we never emit `0x02` ourselves (labelled in reality.rs). Interop evidence in module header. |
| XUDP / PacketAddr | WIRED (VLESS XUDP subset, interop pending); PacketAddr/VMess = ERR | VLESS XUDP (`cmd=3`, outbound default / `packet_encoding: "xudp"`, inbound `cmd=3`, Vision UDP over XUDP, VLESS encryption) implemented as Mux.Cool UDP subset (random per-session GlobalID outbound + echo inbound without cross-connection reuse, labelled approximation; interop vs Xray/sing-box not yet verified). General Mux (non-zero `session_id` / TCP), VLESS `packet_encoding: "packetaddr"`, and VMess XUDP/PacketAddr remain explicit errors. |
| REALITY | APPROX / WIRED (local-tested; interop pending) | Client+server on stock rustls, hybrid X25519MLKEM768, short_id/time window, dest splice fallback. `limit_fallback_upload`/`limit_fallback_download` (camelCase aliases, server-only) wired into the unverified splice as Xray-style per-direction token buckets: gate `after_bytes`, token capacity `burst_bytes_per_sec` only when `> bytes_per_sec` else `bytes_per_sec`, starts full, refill `bytes_per_sec`/s, upload counts replayed raw ClientHello, writes chunked <=64 KiB with async sleep; `bytes_per_sec=0` disables. Local limiter + loopback splice timing/integrity tests only — not Xray-interop-verified. `spider_x`/`spiderX` client-only (single-GET HTTP/1.1 approximation, not Xray's H2 recursive link-crawler / SpiderY `p/c/t/i/r` scheduler): on REALITY auth mismatch completes TLS to dest (webpki roots or `tls.insecure` for the crawl only), sends bounded HTTP/1.1 `GET <path>` with Host=SNI (minimal honest headers), drains bounded response, always errors (never returns a stream; Vision path included); defaults ALPN to `http/1.1` only when `tls.alpn` unset; explicit non-`http/1.1` negotiated ALPN skips GET + errors. Loopback-tested only. ML-DSA-65 = ERR after base64url/size validation (verify key 1952 bytes / seed 32 bytes; wrong-side seed-on-client / verify-on-server also distinct ERR; Xray signature embedding in camouflage cert flight + no interop is the blocker, pure-Rust ml-dsa primitive feasible). No dest ServerHello/flight-length mimicry; uTLS does not reshape the REALITY hello (warns once). |
| SS2022 multi-user | OTHER + ERR here | `align/group2-ss2022-anytls-wg-tun` owns SIP023 identity headers. On this branch `users` arrays and `iPSK:uPSK` passwords are explicit errors. |

## Remaining assessment items

| Item | Pri | Status |
|---|---|---|
| SSH outbound | P1 | WIRED (interop pending): `src/proto_ssh.rs` (`russh` 0.66.2 with `ring` + `flate2`), TCP-only (`dial_udp` returns explicit error), sing-box 1.14 fields (`server`, `server_port` default 22, `user` default `root`, `password`, `private_key` string/array, `private_key_path` with `~/` & `$HOME` expansion, `private_key_passphrase`, `host_key`, `host_key_algorithms`, `client_version`, `cipher`, `mac`, `key_exchange`, `detour`), single cached SSH session reused across dials with retry-once reconnect on dead session, unsupported algorithm/key/field loud-fail. Approximation labelled: empty `cipher`/`mac`/`key_exchange`/`host_key_algorithms` use `russh::Preferred::DEFAULT` rather than Go `x/crypto/ssh` defaults. Unit + in-process `russh::server` loopback tested only; interop vs OpenSSH `sshd` and upstream sing-box 1.14.11 NOT yet tested (no `sshd` in sandbox) — not DONE. |
| DHCP / mDNS DNS | P1 | TODO/OTHER (group3 DNS scope); ERR as unsupported dns type |
| TLS ECH | P1 | WIRED (client PEM subset, upstream interop pending): pure-Rust RFC 9180 base-mode HPKE (`src/ech.rs`: `DHKEM(X25519, HKDF-SHA256)` and `DHKEM(P-256, HKDF-SHA256)` + `HKDF-SHA256` + `AES-128-GCM` / `AES-256-GCM` / `ChaCha20Poly1305`) wired into rustls client ECH for TCP (`tls_util`), QUIC (`quic_proto`, `xhttp` H3), and `naive` outbound (H2 + H3) using static PEM `ech.config` / `ech.config_path` (`"ECH CONFIGS"`). RFC 9460 DNS `HTTPS`/`SVCB` `ech` SvcParam wire parser is implemented and unit-tested, while dynamic DNS HTTPS-RR fetch (config-less ECH / `query_server_name`) is NOT wired (loud-fail). Also NOT implemented (loud-fail): server-side ECH decryption (`ech.enabled` / `key` / `key_path` on inbounds), deprecated bools (`pq_signature_schemes_enabled`, `dynamic_record_sizing_disabled`), `shadowtls` outbound ECH, and combinations with `utls` / `reality` / `disable_sni` / `max_version < 1.3`. RFC 9180 Appendix A KATs + unit + loopback TCP ClientHello capture/decrypt (X25519 + P-256) tested; upstream sing-box interop not yet tested. |
| ACME (`tls.acme`, certificate providers) | P1 | TODO/OTHER (group3); must ERR, not swallow |
| WireGuard multi-peer | P1 | OTHER (group2) |
| V2Ray QUIC transport | P1 | TODO; ERR as unsupported transport type |
| Hysteria v1 | P1 | WIRED (interop pending): `src/proto_hysteria.rs` implements Hysteria v1 (protocol v3) outbound + inbound (TCP + UDP with datagram fragmentation/reassembly, xplus obfs, `up`/`down`/`up_mbps`/`down_mbps`, `auth`/`auth_str`/`users`, `recv_window*`/`max_conn_client`/`disable_mtu_discovery`, `network` string, TLS required). CC reuses this kernel's Brutal-like approximation (`docs/hysteria2-brutal.md`, MinSpeedBPS=16384 floor) — not official Brutal equivalent. `server_ports`/`hop_interval` and array `network` = ERR. Loopback-tested only; **not** interop-verified against official sing-box 1.14.11 or official hysteria v1 yet. |
| TUN system stack / strict_route / auto_redirect | P1 | OTHER (group2 TUN scope); Linux-first |
| Route process/package/Wi-Fi matchers | P2 | Rules with these filters never match today (labelled in route.rs); platform adapters TODO. `clash_mode` matcher is wired (this branch). |
| uTLS TLS 1.2 fingerprint | P2 | APPROX pre-existing (ClientHello profile imitation, labelled; not a browser TLS stack). Plain-TLS shaping now also orders `signature_algorithms` per profile via a wrapping verifier's `supported_verify_schemes` (ClientHello parse test asserts chrome/firefox/safari order + cipher order); still no GREASE/extension-order/ALPS, not JA3/JA4. |
| Hysteria2 Realm | P2 | APPROX (wired, local-tested): Inbound + outbound `realm` (`server_url` http/https with path prefix, `token` with empty omitting `Authorization`, `realm_id`, `stun_servers`, `ip_version`, `port_mapping` defaults/validation) wired in `src/hy2_realm.rs` + `src/quic_proto.rs`: RFC 5389 STUN discovery, hand-rolled HTTP/HTTPS (`webpki-roots`) + chunked SSE rendezvous client, `HYRLMv1\0` SHA-256 XOR-obfuscated UDP hole-punch + symmetric NAT port expansion, `RealmSocket` demux sitting below `ObfsSocket` (raw STUN/punch bypasses salamander while QUIC runs over the same UDP socket), SNI defaulting to `server_url` host, and inbound reconnect/re-register backoff + SSE liveness watchdog. Loud-fail (all paths agree): `realm.http_client`, inbound `realm.stun_domain_resolver`, `realm.port_mapping.enabled=true` (NAT-PMP/UPnP not implemented), and `hysteria-realm` service type. Loopback-tested (fake STUN + fake rendezvous HTTP/SSE, TCP+UDP echo, plain + salamander obfs, negative 404/401); **not** interop-tested against upstream sing-box 1.14 / official hysteria / real NAT / HTTPS public-CA rendezvous. |
| DNS rules / response cache / fakeip v6 | — | OTHER (group3) |
| SS2022 multi-user / AnyTLS UDP / WG / TUN params | — | OTHER (group2) |
| xhttp H2/H3 | — | OTHER (`feat/xhttp-h2h3-20261228`) |
| Naive / uTLS | — | Merged in `merge/naive-utls-20261228` (this branch's base) |

## Verification

Per principle 4, DONE above requires the interop runs recorded in the
branch commit messages / supervisor report (upstream sing-box 1.14.11
both directions where a peer exists). Anything not interop-tested is
listed as untested there, not silently upgraded to DONE.
