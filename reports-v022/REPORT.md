# singbox-rust v0.2.2 — OpenVPN outbound
Started 2026-12-20. Victor: add OpenVPN outbound to Rust sing-box.
Engine: Concord linked (path dep ../concord-openclash) already has OpenVPN client; v8 parallel fix added X.509 v1 acceptance in engine tls.rs (read-only for us).
Work: sing-box JSON type "openvpn" config translation + tests + package.

## Implementation (frontend, 2026-12-20)
- `parse_openvpn` in `crates/singbox-config/src/outbounds.rs` + dispatch arm +
  supported-types error string. Fields per SPEC §10. Inline vs `_path` mutually
  exclusive, `_path` read+inlined via shared `read_pem_file` (base_dir relative).
  mihomo aliases `port`/`cert` NOT accepted (core convention is
  `server_port`/`certificate` everywhere; they fail `unknown_field`, tested).
  Common dialer fields via `parse_dialer` (detour/bind_interface/routing_mark/
  tcp_fast_open/tcp_multi_path/domain_strategy/domain_resolver); `multiplex`
  `unsupported_field`, `network` unknown (proto selects transport, like masque);
  shadowtls detour `engine_unsupported` via existing foldable list.
- `examples/openvpn.json` (throwaway self-signed CA + sequential static key,
  placeholders), README outbound list + OpenVPN section, SPEC §10 addendum.
- Version 0.2.1 -> 0.2.2: Cargo.toml, README (title/features/binaries/UNVERIFIED),
  scripts/build-matrix.sh + smoke-test.sh, bins cli version + `with_openvpn` tag,
  rule_set_sync UA, cli_tests. Release matrix NOT built (coordinator).

## Hermes spec review mitigations (reports-v022/hermes-spec.md)
Applied in frontend:
- P0-1: explicit AEAD cipher policy always emitted (default AES-256-GCM +
  [AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305]; cipher-only pins data-ciphers;
  data-only sets cipher=data[0]; mismatch `conflict`); CBC only when explicitly
  configured + check notice; CBC/out-of-policy `data_ciphers_fallback` refused.
- P0-2 (frontend half): `remote_dns_resolve`/`dns` consistency errors, IP-literal
  DNS grammar validation at `$.outbounds[i].dns[j]`, cap 8, local-DNS notice.
- P1-1 (partial, by design): shared `read_pem_file` now requires regular file
  ≤1 MiB (no FIFO/device hang/OOM) for ALL callers; path semantics unchanged
  (absolute allowed, relative to config dir) — consistent with existing core
  handling, config author is trusted and can inline the same material. No
  base-dir confinement (would diverge from core + break absolute cert paths).
- P1-3: openvpn engine build errors mapped to generic diagnostic (no engine
  text quoting secret material); sentinel secret-hygiene tests for
  diagnostics/notices.
- P2-1: `peer_info` key/value injection validation (reserved IV_PROTO/
  IV_CIPHERS/IV_LZO refused), username/password CR/LF/NUL refused.
- P2-3: `mtu` 1280..=65495 engine range; `tls_crypt_v2` PEM label validated.
- P2-5: `tls_auth` without `key_direction` -> bidirectional slot-0 notice.
- Extra: `server` charset/length, `comp_lzo`+CBC conflict, legacy auth
  (MD5/SHA1) notice, explicit `auth: SHA256` default emitted.
Engine-boundary (not frontend, concord read-only): fake-server no-leak/pushed-
option runtime tests (P0-2 runtime, P1-4), v1-cert verifier scope + single-CA
pinning (P1-2; README disclosure added), real vpngate interop UNVERIFIED.
agy acct1/2/3 RESOURCE_EXHAUSTED — Hermes deepseek covered spec review.

## Tests
- `crates/singbox-config/tests/v022_openvpn.rs`: 14 tests (minimal user/pass,
  full fields, path inlining, missing ca/credentials, inline/path conflict,
  tls wrap exclusion, bad enums/key_direction, unknown/unsupported/alias,
  missing server/port, cipher policy, DNS no-leak, injection/bounds, secret
  hygiene, key_direction notice).
- `cargo test -p singbox-config` (jobs=2): 6+18+6+14+14 passed, 0 failed.
- CLI (debug build): `sing-box version` -> `sing-box version 0.2.2-rust` with
  `with_openvpn` tag; `sing-box check -c examples/openvpn.json --json` ->
  `{"ok":true,"errors":[]}` exit 0; all 9 examples check ok.

## Acceptance test (2026-12-20, localhost only, real OpenVPN server)

Binary: pre-existing `target/debug/sing-box` (107M, sha256
3f98bce089f666cef4a84165cb0d1eb6f0b9a1f451179406a088adc21c7c682b),
`sing-box version 0.2.2-rust`, tags include `with_openvpn`. Not rebuilt.
Server: `openvpn` was absent; installed via apt (root):
`OpenVPN 2.6.19 x86_64-pc-linux-gnu [SSL (OpenSSL)] ... [AEAD] [DCO]`,
OpenSSL 3.0.13. Concord tree untouched (read-only greps only).
Fixture + verbatim logs: `reports-v022/acceptance/` (scenario2.sh,
responder.py, helpers.py, gen.sh, run2-*.txt). Certs/keys throwaway in
/tmp, not saved.

Environment constraints (proven, affect level of proof):
- No NET_ADMIN in init ns (`Cannot ioctl TUNSETIFF ... Operation not
  permitted`); whole fixture ran inside `unshare -rn` (user+net ns, lo up),
  so server/client/targets are localhost-only and isolated.
- Sandbox seccomp: UDP `sendto`/`sendmsg` to 127.0.0.1 -> `PermissionError:
  [Errno 1] Operation not permitted` (connected UDP `send()` works);
  TCP `connect()` to non-loopback (incl. local tun IP) -> EPERM.
  => OpenVPN `proto udp` cannot run here: client handshake `timed out`,
  server log shows no client connection at all (engine link.rs send_to /
  batch send swallowed). UDP-proto interop remains UNVERIFIED in this
  sandbox (same class as README UNVERIFIED #2). All E2E below is
  `proto tcp` (server `proto tcp-server`), data channel AES-256-GCM,
  tls-auth key_direction 1/0, topology subnet, push DNS+route.
- Kernel delivery to listening sockets from non-lo ingress is dropped in
  this sandbox (proven by tun packet injection: SYN/UDP to bound sockets
  never delivered, no SYN-ACK, while ICMP echo reply and TCP RST to a
  closed port are generated; forwarding via veth same). So the tunnel
  target is a userspace TCP/UDP/DNS responder on the server tun device
  (AF_PACKET capture/inject, dummy listeners bound to suppress kernel
  RST/ICMP): packets still traverse real OpenVPN decrypt/encrypt and the
  sing-box netstack; only the final socket delivery is userspace.
  Peer IP in responses (10.8.0.2/10.9.0.2) proves tunnel origin; direct
  kernel route to the tunnel IP is EPERM-blocked anyway (curl_exit=7).

Certs (openssl, verified `openssl x509 -text`): v3 CA/server(EKU
serverAuth)/client(EKU clientAuth) all `Version: 3 (0x2)`; v1 CA/server/
client (no extensions) all `Version: 1 (0x0)`; unrelated v3 wrong CA.

### 1. E2E v3 cert auth (mixed 127.0.0.1:17890 -> ovpn -> 10.8.0.1)
Server: `VERIFY OK: depth=1, CN=Accept Test CA v3`, `VERIFY EKU OK`,
`[client1] Peer Connection Initiated`, `MULTI: Learn: 10.8.0.2`,
`PUSH_REPLY,dhcp-option DNS 10.8.0.1,route 10.8.0.0 255.255.255.0,...,
ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM`,
`Data Channel: cipher 'AES-256-GCM', peer-id: 0`.
```
$ curl -s -x socks5h://127.0.0.1:17890 http://10.8.0.1:18080/via-tunnel
OVPN-E2E-OK peer=10.8.0.2:56025
curl_exit=0
$ curl -s -x socks5h://127.0.0.1:17890 http://tunnel.test:18080/via-dns
OVPN-E2E-OK peer=10.8.0.2:56027
curl_exit=0
responder: TCP DATA peer=10.8.0.2:56025 req='GET /via-tunnel HTTP/1.1'
responder: DNS-QUERY peer=10.8.0.2:56026 name=tunnel.test
responder: UDP peer=10.8.0.2:56028 data=b'hello-udp'
sing-box: [TCP] 127.0.0.1:33608 --> 10.8.0.1:18080 match Match using ovpn
```
Level proven: full TCP E2E + remote DNS over tunnel (query+response,
name only resolvable via tunnel DNS) + UDP packet delivery into tunnel.
SOCKS UDP-associate reply timed out at the test client: reply path is
sing-box UDP relay `send_to` to 127.0.0.1, EPERM-blocked by sandbox
(DNS UDP response through the same tunnel did reach the engine, so
UDP-in-tunnel both ways is proven; SOCKS-UDP return is not).

### 2. E2E username/password auth (no client cert, example shape)
Server `verify-client-cert none` + `auth-user-pass-verify ... via-env`
(script-security 3 required for password env; at level 2 password env is
scrubbed and auth fails — fixture issue, not client). Check script saw
`user=[alice] pass_len=11`. Result identical to v3:
`OVPN-E2E-OK peer=10.8.0.2:56530`, DNS `tunnel.test` via tunnel,
`[alice] Peer Connection Initiated`, `Data Channel: cipher 'AES-256-GCM'`.

### 3. v1 cert server (v1 CA + v1 server + v1 client, 10.9.0.0/24)
Full E2E, same level as v3 (not handshake-only):
```
$ curl -s -x socks5h://127.0.0.1:17890 http://10.9.0.1:18080/via-tunnel
OVPN-E2E-OK peer=10.9.0.2:48912
curl_exit=0
$ curl -s -x socks5h://127.0.0.1:17890 http://tunnel.test:18080/via-dns
OVPN-E2E-OK peer=10.9.0.2:48914
server: VERIFY OK: depth=1, CN=Accept Test CA v1 / depth=0, CN=client1
server: PUSH_REPLY,...,ifconfig 10.9.0.2 255.255.255.0,...,cipher AES-256-GCM
responder: DNS-QUERY peer=10.9.0.2:48913 name=tunnel.test
```

### 4. Negative: wrong CA (fail closed, no leak)
Client ca = unrelated wrong CA; direct outbound present but route final
= ovpn; leak listener 127.0.0.1:18081 (positive control hit recorded).
```
curl via socks to 10.8.0.1:18080/should-not-arrive -> curl_exit=52
curl via socks to 127.0.0.1:18081/should-not-leak  -> curl_exit=52
sing-box: dial ovpn ... error: make OpenVPN handshake: openvpn tls
  handshake: invalid peer certificate: UnknownIssuer   (both dials)
responder log: (empty, 0 hits)
leak listener hits: only HIT path=/direct-control (0 should-not-leak)
```

### 5. Negative: tunnel down (no server listening, fail closed)
```
curl via socks to 10.8.0.1:18080 -> curl_exit=56
curl via socks to 127.0.0.1:18081 -> curl_exit=56
sing-box: dial ovpn ... error: make OpenVPN handshake: Connection
  refused (os error 111)   (both dials)
leak listener hits: only HIT path=/direct-control (0 should-not-leak)
```

### 6. Regression
- `cargo test -p singbox-config --jobs 2`: 6+18+6+14(v022_openvpn)+14
  passed, 0 failed.
- All 9 `examples/*.json`: `sing-box check --json` ->
  `{"ok":true,"errors":[]}` exit 0 each (incl. openvpn.json).

### Blockers / not proven
- `proto udp` wire interop: blocked by sandbox seccomp UDP sendto EPERM
  (both engine and OpenVPN server); needs a host without that filter.
  Engine also swallows the EPERM and reports only handshake `timed out`.
- SOCKS UDP-associate reply delivery to a local client: same EPERM.
- Kernel-socket target behind tunnel (real HTTP daemon on tun IP):
  sandbox drops non-lo ingress delivery to listening sockets; userspace
  responder used instead (see constraints). On a normal host this is
  ordinary routing and not an engine concern.
- tls-crypt / tls-crypt-v2, CBC ciphers, comp_lzo, IPv6 tunnel, real
  vpngate/public server: not exercised.

## Rework after Hermes code review (2026-12-20, hermes-review.md P0=0 P1=3 P2=7 P3=6)

Scope: `~/workspace/singbox-rust` only; concord tree read-only (greps only).
Acceptance E2E above (real OpenVPN 2.6.19 v3/v1/userpass/wrong-CA/no-leak,
fixture `reports-v022/acceptance/`) is the runtime evidence for P2-R5 rows
feasible in this sandbox; remaining runtime gaps are named in README
UNVERIFIED #7 (proto udp, tls-crypt/v2, CBC, comp_lzo, IPv6 tunnel, pushed
redirect-gateway/block-ipv6/auth-token, vpngate, rekey soak).

Per-finding disposition:
- P1-R1 notices surfaced: `check` text prints `[NOTICE] ...` to stderr before
  `OK` (exit code unchanged), `check --json` carries `warnings` array (alias
  `notices`, also present empty on error), `run` prints notices to stderr at
  startup and after successful reload. CLI tests
  `cli_check_openvpn_notices_visible_and_secrets_hidden` +
  `cli_run_openvpn_notices_at_startup` prove visibility + secret non-echo.
- P1-R2 path confinement: relative `*_path` canonicalized and confined to the
  canonical `-D` working directory for OpenVPN and TLS `certificate_path`
  alike (`..`/symlink escape rejected); absolute paths allowed as an explicit
  config-text choice (upstream sing-box/mihomo convention for
  `certificate_path`, e.g. `/etc/ssl/...`) with a surfaced notice when an
  OpenVPN `*_path` resolves outside `-D`. Threat model documented in
  README/SPEC §10 (trusted author vs downloaded config; contents inlined into
  engine only, never echoed). File opened once, validated on the fd
  (regular file, 1 MiB cap, bounded read, UTF-8, O_NONBLOCK so FIFO cannot
  hang) — no metadata/read TOCTOU. Matrix tests: `../`, absolute outside
  (+notice), absolute inside (no notice), symlink out/in, FIFO, oversized,
  invalid UTF-8, missing (single diagnostic).
- P1-R3 single-CA pinning: `ca`/`ca_path` must contain exactly one
  CERTIFICATE block (multi-root/zero rejected at the source field); every
  openvpn outbound emits the CA-only notice; README/SPEC corrected: no
  hostname binding or revocation on ANY chain (all-v3 included, per engine
  `tls.rs` NotValidForName mapping), pre-v3 via manual verifier.
- P2-R4 route.final omitted + direct first + openvpn present -> notice
  (both `route: {}` and no route section; explicit final / openvpn-first
  produce none). Tested.
- P2-R5 runtime rows: acceptance fixture referenced in README/SPEC/REPORT;
  pushed DNS/route + tunnel-down/wrong-CA no-leak proven there; unproven
  pushed-option/mode rows named in README UNVERIFIED #7.
- P2-R6 `auth: MD5` refused (`unsupported_value`, no legacy opt-in), SHA1
  notice kept; `comp_lzo: true` with AEAD now notices (CBC still conflict).
- P2-R7 DNS: bare IPv6 and `[IPv6]` (no port) accepted via SocketAddr/IpAddr
  parsing; duplicates (incl. normalized `1.1.1.1` vs `udp://1.1.1.1:53`),
  port 0, and non-udp/tcp schemes rejected at `dns[j]`.
- P2-R8 explicit empty `data_ciphers` (`[]`/`[""]`/`[":"]`/`""`) rejected;
  invalid entries reported at `data_ciphers[j]`.
- P2-R9 `server` validated as IP literal (bracketed IPv6 normalized) or
  RFC 1123 hostname (all-numeric dotted forms must be valid IPv4);
  username/password capped at 256 bytes.
- P2-R10 regression matrix: v022_openvpn tests 14 -> 25 (path matrix,
  single-CA, route notice, MD5/comp_lzo, DNS IPv6/dup, empty data_ciphers,
  server/credential bounds, tls/insecure/skip_cert_verify aliases,
  tls_crypt_v2 structure + `_path` field, expanded sentinel secrets for
  username/certificate/key/tls_crypt/tls_crypt_v2, example check) + 2 CLI
  notice/secret tests. Cert-verifier rows (v1/wrong-CA/expired) are runtime
  rows covered by the acceptance fixture, not frontend unit tests.
- P3-R11 SPEC mtu table fixed to `1280..=65495` (engine default 1500 noted
  in README/SPEC). P3-R12 `_path` base documented as `-D` working directory
  (default cwd), not config directory. P3-R13 source-field tracking:
  tls_crypt_v2 `_path` errors at `tls_crypt_v2_path`, failed `ca_path` no
  longer duplicates missing-`ca`; other engine dry-run failures remain the
  generic non-secret diagnostic at `$.outbounds[i]` by design (P1-3).
  P3-R14 tls_crypt_v2 full structure (one labelled block, base64 body
  decodes >256 bytes, mirroring engine). P3-R15 `peer_info` `IV_VER` now
  reserved/refused; array-value `", "` join documented; `bbr3` documented
  as intentionally not exposed (engine silent fallback). P3-R16 `format`
  secret-preservation documented; `examples/openvpn.json` automated check
  test (library + CLI examples); README UNVERIFIED names pushed-option /
  tunnel-down scope precisely.

Tests (jobs=2, offline):
- `cargo test -p singbox-config`: 6+18+6+25(v022_openvpn)+14 passed, 0 failed.
- `cargo test -p sing-box --test cli_tests -- openvpn_notices`: 2 passed.
- All 9 `examples/*.json`: `check --json` ok=true exit 0 (openvpn.json
  carries the CA-only notice in `warnings`); text check prints `[NOTICE]`
  + `OK`, exit 0.

## Release package
- Review gate: Hermes rereview PASS P0=0 P1=0 P2=0 P3=9 (hermes-rereview.md). agy acct1/2/3 RESOURCE_EXHAUSTED (38h/88h/69h), Hermes deepseek-v4.1-flash spec+review+rereview.
- Four binaries built (build-matrix.log; arm64-glibc first failed linker missing after VM restart, rerun rc=0): amd64-glibc 40,414,496; amd64-musl 41,315,080; arm64-glibc 34,755,888; arm64-musl 34,052,000.
- Package singbox-rust-v0.2.2-linux-release.tar.gz 65,067,736 B sha256 a29507d25007a3ba93e449940448ae992688f72f715e2471c9efefa81a0cf63d. amd64-musl version/check openvpn.json ok with CA notice warning.
