# sing-box alignment — group 3 (DNS rules/API, swallow-params, unimplemented API/endpoints/ACME)

Baseline: master `66e7828`. Branch: `align/group3-dns-api`. Rule: every upstream
parameter is either truly wired or an explicit error at `check`/`run` — never
silently ignored. Status legend: DONE = wired + tested; ERR = explicit error +
reason; TODO = not yet.

## Gap table (audited 2026-12-28 against baseline source)

| # | Area | Baseline state | Target |
|---|------|----------------|--------|
| D1 | `dns.rules[]` (matchers + actions) | completely ignored | route/reject/predefined actions; domain/domain_suffix/domain_keyword/domain_regex/query_type/inbound matchers; logical and/or; invert; legacy `{server,...}` form |
| D2 | `dns.disable_cache/disable_expire/independent_cache/cache_capacity/reverse_mapping/client_subnet/optimistic` | ignored (no cache at all) | real response cache honouring disable_cache/cache_capacity; others wired or ERR |
| D3 | `dns.fakeip.inet6_range`, fakeip AAAA | ignored, v4 only | inet6_range pool or ERR; AAAA synthetic |
| D4 | DNS server types `quic`,`h3`,`hosts`,`dhcp`,`mdns` | ERR unsupported (ok) but `hosts` easy | hosts wired; quic/h3/dhcp/mdns ERR with reason |
| D5 | DNS server fields `detour`,`domain_resolver`,`tls`,`headers`,`address_resolver`,`address_strategy`,`address_fallback_delay`,`client_subnet`,`strategy` (legacy) | ignored | wired or ERR per field |
| D6 | DNS rule actions `evaluate`,`respond`, matcher `rule_set`,`geosite`,`clash_mode`,`auth_user`,`protocol`,`network`,`ip_version`,`source_ip_cidr`,`outbound` | ignored (no rules at all) | wired where context exists, else ERR |
| A1 | `experimental.clash_api` | silently ignored | real minimal Clash API (version/configs/proxies/traffic stub-free) or ERR |
| A2 | `experimental.v2ray_api` | silently ignored | ERR (gRPC stats not implemented) |
| A3 | `experimental.cache_file` | silently ignored | ERR or wired for fakeip persistence |
| A4 | `experimental.debug` | silently ignored | ERR per subfield |
| E1 | `endpoints[]` type validation | merged into outbounds; unknown type ERRs as outbound; `tailscale` unknown | wireguard endpoint validated; tailscale ERR explicit; unknown ERR |
| E2 | endpoint fields (`system`,`name`,`mtu`,`address`,`peers[].allowed_ips`...) | partially read by vpn.rs | unknown/unsupported fields ERR |
| C1 | `tls.acme` (inbound) | only rejected with reality | WIRED (mock-CA tested, real-CA interop pending) in `src/acme.rs` (incl. 1.14 `profile` in `newOrder`; IP-domain `shortlived` auto-selection unreachable because IP identifiers loud-fail); `dns01_challenge`/wildcard/IP-id/outbound/static-cert-conflict/reality-combo/non-P256 `account_key` ERR loudly (`key_type` is `certificate_providers`-only in 1.14.11, unknown on inline `tls.acme`) |
| C2 | `tls.certificate_provider` | ignored | ERR |
| S1 | unknown top-level keys | ignored | ERR (upstream strict) |
| S2 | unknown fields in inbounds/outbounds/dns/route/log/ntp/certificate | ignored | ERR via allowlists per type (swallow-params class) |
| S3 | `check` unknown inbound type | passes check, fails run | ERR at check |
| S4 | `log` fields (`disabled`,`level`,`output`,`timestamp`) | ignored | wired (level/output/timestamp/disabled) |
| S5 | `ntp` section | ignored | ERR if enabled (not implemented) |
| S6 | `certificate` section / `certificate_providers` | ignored | ERR |
| S7 | CLI subcommands (`format`,`merge`,`rule-set`,`tools`,`geoip`,`geosite`,`generate` partial) | unknown-command ERR | each: implement format/merge or ERR naming upstream command |
| S8 | config comments in JSON, `-C` directory merge, multiple `-c` | comments break parse; single -c only | comment stripping; multiple -c merge; -C |
| S9 | `route.default_domain_resolver`,`route.default_network_strategy` etc. | partially | audit + wired/ERR |

## Per-item status

- Chunk 1 (D1–D6): DONE/ERR in `src/dns.rs` (`717a31c`).
- Chunk 2 (A2, A3, A4, E1, E2, C1, C2, S1–S6, S9): DONE/ERR in `src/validate.rs`, `src/engine.rs`, `src/route.rs`, `src/main.rs`, `tests/strict_validation.rs` (37/37 tests).
- Chunk 3 (A1, S7, S8): DONE/ERR in `src/clash_api.rs`, `src/config_util.rs`, `src/core.rs`, `src/outbound_basic.rs`, `src/engine.rs`, `src/validate.rs`, `src/main.rs`, `tests/clash_api_cli.rs` (4/4 tests; `strict_validation` 37/37).

## 2026-12-29 Codex review fixes (`fix/dns-api-20261229`, base align3 `1f1dff4`)

Integration note (10 align3 / 11 gap-p0): gap-p0 `1c219f4` `probe_delay`
(TCP-only), `serve_ws` (write-only, no Ping/Pong/Close) and
`parse_h3_response` (missing Content-Type accepted) were evaluated and
**not adopted** — those implementations are the API-02/API-04/DOH3-01
defects. This branch keeps the single explicit-501 Clash API model; the
10/11 merge must pick one model, not mechanically stack both.

| ID | Sev | Status on this branch |
|---|---|---|
| DNS-01 | P1 | Fixed: wire cache key now `(server_key,qtype,qclass,qname,ecs,rewrite_ttl,edns(do,udp_size)|none,rd,ad,cd)`; entries carry insertion time and hits decrement answer/authority/additional TTLs by age (OPT pseudo-RR skipped, saturating); non-reusable queries bypass cache both ways (client EDNS options incl. ECS, QDCOUNT!=1, OPT/IXFR/AXFR/ANY, multiple/misplaced OPT, non-zero EDNS version/ext-rcode, non-OPT records such as TSIG, malformed); TC, extended-RCODE (e.g. BADVERS) and answers with no TTL in any section (and no `rewrite_ttl`) are not cached; cache lifetime is the min TTL across answer/authority/additional; hits echo the client's question case (0x20). Unit + UDP-stub exchange tests. |
| API-01 | P2 | Fixed: `PUT /configs` returns 501 JSON, never unconditional 204. `PATCH /configs` mode update unchanged, but non-`mode` fields now return explicit 501 instead of silent 204. Test added. |
| API-02 | P2 | Already explicit 501 for `GET /proxies/{name}/delay` (404 first if missing); added explicit 501 for `GET /group/{name}/delay` (was 404; 404 first if group missing, 400 on bad %-encoding). No TCP-only probe reported as HTTP delay. Tests lock this in. Real HTTP/HTTPS probing remains unimplemented (501), not approximated. |
| API-04 | P2 | Already explicit 501 for `/traffic` `/logs` `/memory` `/connections`, including with `Upgrade: websocket` and `DELETE /connections/{id}`; no write-only socket. Tests lock this in. Real WS streaming remains unimplemented (501). |
| DOH3-01 | P2 | No DoH3/DoQ client on this branch: `type: quic`/`h3` and `quic://`/`h3://` addresses error loudly at config load, scheme matching case-insensitive (`QUIC://...:853` included), unknown `://` schemes also error (tests added). Same-class hole fixed in DoH: `query_https` now rejects missing/wrong/duplicate response `Content-Type` and obs-fold-forged headers (requires exactly one `application/dns-message`, well-formed parameters allowed) with unit tests. If gap-p0 `dns_quic.rs` is adopted at 10/11 integration, `parse_h3_response` must reject missing Content-Type before merge. |

### DNS self-check (8 items)

| Item | State (code as-is) |
|---|---|
| Cache key | Lookup `(server_key,strategy,host,ecs,rewrite_ttl)`; wire key above incl. QCLASS/DO/RD/CD; client-EDNS-option queries bypass. |
| TTL | Entry expiry = min answer TTL (or `rewrite_ttl`); hits decrement RR TTLs by age; `disable_expire` keeps serving with TTL floored at 0. Negative/NODATA cached only when authority/additional carries a TTL (e.g. SOA) or `rewrite_ttl` is set; NXDOMAIN (rcode!=0) and BADVERS never cached. |
| TCP fallback | UDP TC bit -> retry over TCP (`query_udp`); connected UDP socket (peer-filtered), 5s timeout, no ID/question re-validation of upstream reply beyond caller ID rewrite — residual risk noted, not fixed here. |
| Certificates | DoT/DoH verify against webpki roots, SNI = server host; DNS-server `tls` object (incl. `insecure`, custom CA/`server_name`) is an explicit "not implemented" error when non-default — no silent insecure mode. |
| ECS | Configured global/server/rule `client_subnet` injected as EDNS0 ECS (spliced into existing OPT, client ECS left untouched); client-supplied EDNS options now bypass wire cache so ECS-scoped answers cannot leak across clients. Response ECS scope not validated. |
| FakeIP | v4/v6 pools, allocation + reverse mapping, oldest evicted when full; fakeip answers bypass wire cache; AAAA without `inet6_range` returns empty NODATA. |
| Cancellation | 5s per-exchange upstream timeouts; dropping the future cancels socket I/O (tokio); admission semaphore 256 in-flight + bounded waiters (256+2048) with 1s queue then explicit error. |
| Capacity | `cache_capacity` LRU (default 4096, <1024 ignored per upstream), `disable_cache`/`independent_cache` honoured; concurrency caps above bound tasks/sockets under query flood. |

### Swallow-params status

The original "73 params / 26 failures" list was not present in this repo or
the task materials; status is therefore reported against the 23-row gap
table above (D1-D6, A1-A4, E1-E2, C1-C2, S1-S9: all DONE-wired or
ERR-explicit per chunk commits, covered by `tests/strict_validation.rs`,
`tests/clash_api_cli.rs` and `src/dns.rs` tests) plus DNS-01/API-01/DOH3-01
above = 26 rows. Anything not wired errors at `check`/`run`; remaining
known-unimplemented surfaces are the explicit 501 Clash API endpoints and
loud-error DNS server types/fields listed above. Old-config regression:
legacy `address` DNS servers, legacy `{server,...}` DNS rules and
`examples/minimal.json` remain covered by existing tests.

### Gates (2026-12-29, local; branch push triggers no CI — release.yml is tags/workflow_dispatch only)

- `cargo fmt --check`: FAIL, 44 diff hunks / 10 files, all pre-existing
  (baseline `1f1dff4`: 60 hunks; touched files `src/dns.rs`/`src/clash_api.rs`
  are fmt-clean after this change).
- `cargo check --workspace --all-targets`: PASS.
- `cargo test --workspace`: lib 226 passed / 5 failed / 1 ignored; the same
  5 failures (`masque_connect_*` x3, `tuic_loopback_tcp_udp`,
  `tun_tcp_unacked_backpressure_*`) fail identically on baseline `1f1dff4`
  (verified by stash). Integration: `clash_api_cli` 5/5,
  `strict_validation` 42/42 (incl. legacy `address` servers, legacy
  `{server,...}` rules, `examples/minimal.json` old-config regression).
- `cargo clippy --workspace --all-targets -- -D warnings`: FAIL, 95 errors,
  identical count on baseline `1f1dff4`; none introduced by this change
  (`src/clash_api.rs` 0; `src/dns.rs` 7, all pre-existing locations).
