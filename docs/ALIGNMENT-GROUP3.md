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
| C1 | `tls.acme` (inbound) | only rejected with reality | ERR explicit (ACME client not implemented) unless implemented |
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
