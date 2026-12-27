# RESULT C — Official server list + egress filtering + TLS-OSSH + meek unfronted (2026-12-23)

Implementation: Hermes CLI in six batches (deepseek primary), ember cross-review of server_list/tls_ossh, MoA cross-review of meek; Muse supervised acceptance and live connection testing. Clean-room behavioral rewrite, GPL-3.0-or-later. Production untouched.

## Additions/Changes
- `src/server_list.rs`: Official list download (default `https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed`, webpki-roots verification, HTTP CONNECT proxy via `https_proxy` environment variable, Range resume) + zlib decompression cap + `signingPublicKeyDigest=sha256(public key b64 string)` verification + RSA PKCS#1 v1.5/SHA-256 signature verification (default public key same as sing-box outbound) + line-by-line decoding with bad-line skip count + `filter_entries(region, protocol)` / `region_counts`.
- `src/server_entry.rs`: Typed fields tlsOSSHPort/meekServerPort/meekCookieEncryptionPublicKey/meekObfuscatedKey; `supports_protocol` (PASSTHROUGH suffix stripping + TLS-OSSH special case), `dial_port`, `protocol_uses_legacy_passthrough`, `validate_protocol`.
- `src/config.rs`: Protocol extended with OSSH / TLS-OSSH / UNFRONTED-MEEK-OSSH / UNFRONTED-MEEK-HTTPS-OSSH.
- `src/tls_ossh.rs`: Passthrough message (HKDF+HMAC, v2 time-factor / legacy two modes) injected into ClientHello random (custom rustls SecureRandom injecting via [32,2,32] fill sequence, locked by packet-capture test, falling back to true random on sequence mismatch); SkipVerify (relying on OSSH hostkey pin); `TlsOsshDialer`.
- `src/meek.rs`: meek unfronted HTTP/HTTPS. NaCl box cookie (hand-written curve25519-dalek+salsa20+poly1305, verified against Go KAT vectors) + obfuscator preamble obfuscation + Set-Cookie v4 session update (saved immediately from response headers) + keep-alive POST polling stream + chunked trailer consumption + Range 206 resume + shutdown drain. HTTPS selects passthrough mode by capability variant, omits SNI by default, ALPN http/1.1.
- `src/instance.rs`: relay_protocol and dial port follow protocols[0], precheck validates per protocol.
- `examples/live_dual.rs`: Download/local list signature verification → dual-region concurrency → direct-tcpip to ip-api.com to verify egress country; `--protocol/--list-file/--sni/--host`.

## Tests
- cargo test: 142 passed / 0 failed (baseline 89, 53 added).
- Cross-review: ember (server_list+tls_ossh) P0=0/P1=0/P2=12 groups, report `../CROSS5_EMBER_REVIEW_SERVERLIST_TLS.md`; MoA (meek) P0=2/P1=2/P2=6, report `../CROSS5_MOA_REVIEW_MEEK.md`, of which P0×2+P1×2 are fixed with regression tests, and P2 remains unfixed (see unverified items).

## Official Live Connection Tests (2026-12-23, local egress; list 426 entries, 0 skipped, 27 regions)
| Protocol | Dual Instances | Result |
|---|---|---|
| OSSH (end-to-end download + signature verification) | US 45.79.143.17 / DE 82.165.110.196 | PASS (connected on first entry) |
| TLS-OSSH | US 139.144.40.130 / DE 57.129.25.64 | PASS |
| UNFRONTED-MEEK-OSSH | US 74.208.179.142 / DE 57.129.25.69; retest CA 154.21.146.115 / DE 57.129.2.59 | PASS (first 8 US entries all timed out, entry availability fluctuated) |
| UNFRONTED-MEEK-HTTPS-OSSH | US 45.79.143.17 / DE 217.160.191.94 | PASS (connected on first entry; widespread timeouts before legacy passthrough fix) |

All egress countries matched the selected egress_region (echoed by ip-api).

## Unverified / Not Done
- fronted meek, QUIC-OSSH, Shadowsocks-OSSH, inproxy, tactics (transformed SNI/hostname, cookie padding parameters), obfuscated session ticket, udpgw/UDP, server entry signature (Ed25519) verification, list persistence/ETag/periodic refresh, discovery/DSL.
- meek P2: fixed 100ms polling without backoff/jitter, fixed 3 retries, cookie max padding 8192 (upstream default 256), alternate cookie-name/content-type unimplemented, NaCl ephemeral keys not zeroized, header total size/mpsc backpressure cap.
- TLS session ticket caching unimplemented (full handshake on reconnect); SecureRandom injection coupled to rustls 0.23.49 fill sequence, upgrades must re-verify packet-capture test.
- Long-term stability/throughput/multi-instance concurrency stress untested; upper-layer integration not wired to this batch's new protocols.
