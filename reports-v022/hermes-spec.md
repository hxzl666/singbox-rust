# hermes-spec review — singbox-rust v0.2.2 OpenVPN outbound design

Reviewed artifacts:
- Design: `SPEC.md` §10, field list in `reports-v022/hermes-spec-prompt.txt`
- Frontend implementation: `crates/singbox-config/src/outbounds.rs` (`parse_openvpn`,
  `parse_pem_or_path`), `crates/singbox-config/src/tls_transport.rs` (`read_pem_file`),
  `crates/singbox-config/src/lib.rs` (dry-run gate), `crates/singbox-config/tests/v022_openvpn.rs`
- Concord engine (read-only): `../concord-openclash/src/concord/crates/config/src/proxy/openvpn.rs`,
  `crates/proxy/src/openvpn/{config,mod,control,push,tunnel,tls,keys,wrap}.rs`

Severity: **P0** ship-blocker / exploitable downgrade or leak; **P1** must fix before
shipping; **P2** hardening; **P3** follow-up. Each finding states the concrete mitigation
the implementation must carry.

---

## P0

### P0-1 — Silent AEAD→CBC downgrade; cipher policy is not fail-closed

**Risk.** The design accepts `cipher`, `data_ciphers`, and `data_ciphers_fallback` with no
non-fallback policy. Frontend accepts all CBC ciphers (`outbounds.rs:149-157`) and emits
`cipher`/`data-ciphers` only when supplied (`outbounds.rs:3606-3626`, `3799-3813`). The
engine then negotiates permissively (`openvpn/config.rs:214-274`):

- If `data_ciphers` is empty (normal when the user sets only `cipher`, or neither), a
  server-pushed `cipher` that differs from the configured cipher is accepted as long as it
  is in `OPENVPN_CIPHERS` (`config.rs:243-253`) — e.g. client configured `AES-256-GCM`,
  server pushes `AES-256-CBC` → CBC is selected.
- If `data_ciphers` is non-empty and the server offers no common cipher, `fallback` is
  returned without checking it was offered or is part of the policy
  (`config.rs:224-241`). A server pushes an unknown cipher and forces the configured CBC
  fallback.
- When `data_ciphers` is empty with no pushed list, `negotiate` returns `self.cipher`;
  when `data_ciphers` is non-empty, the options string uses `data_ciphers[0]`
  (`config.rs:167,182`) while `self.cipher` can still be the engine default
  `AES-128-GCM` (`config/openvpn.rs:87-90`) → policy/advertisement mismatch.

**Mitigation the implementation must have.**
1. Always emit a **non-empty explicit policy**:
   - Default (when neither `cipher` nor `data_ciphers` is given):
     `cipher = "AES-256-GCM"`, `data-ciphers = ["AES-256-GCM","AES-128-GCM","CHACHA20-POLY1305"]`
     (OpenVPN 2.6 AEAD default), never leave the engine's empty-string default in play.
   - `cipher` given without `data_ciphers` → emit `data-ciphers: [cipher]`.
   - `data_ciphers` given without `cipher` → emit `cipher: data_ciphers[0]`.
   - Both given and `data_ciphers[0] != cipher` → `conflict` at `$.outbounds[i].cipher`
     (or deterministically normalize and test; do not silently emit inconsistent fields).
2. CBC (`AES-128/192/256-CBC`, `AES-CBC` alias) is legacy: accept only when explicitly
   named by the user, never in defaults, and emit a non-silent `notices` entry in `check`.
   Reject `data_ciphers_fallback` unless it is AEAD **and** present in `data-ciphers`;
   reject CBC fallback with `unsupported_value` (engine's fallback path is reachable from
   any server-pushed unknown cipher, so a CBC fallback re-creates the downgrade). If
   vpngate compatibility requires CBC fallback, the design needs an explicit
   `allow_legacy_cbc: true` opt-in field and it must still not override an AEAD-only
   `data-ciphers` policy.
3. Normalize/dedupe upper-case cipher names; reject empty `data_ciphers` arrays after
   splitting; map every invalid entry to the correct JSONPath.
4. Required tests: AES-256-GCM-only config + fake server pushing `AES-256-CBC` must fail
   handshake (never negotiate CBC); GCM `data-ciphers` + CBC fallback must fail `check`
   (or with opt-in, fake server pushing unknown cipher must not reach CBC); defaults
   emitted explicitly; `cipher`/`data_ciphers[0]` mismatch is `conflict`.

### P0-2 — Fail-closed / no direct-or-DNS leak invariant is not enforced by the design

**Risk.** The design has no consistency rules or tests around `remote_dns_resolve`/`dns`,
and no tunnel-down no-leak gate. Concrete silent paths:

- `outbounds.rs:3763-3764` accepts `remote_dns_resolve` and `dns` independently; `dns`
  entries are only checked as non-empty strings. `remote_dns_resolve: true` with
  `dns: []` is accepted.
- Engine `Tunnel::lookup` (`openvpn/mod.rs:106-114`) falls back to the host resolver
  outside the tunnel whenever `config.dns` is empty. `remote_dns()` returns an empty
  list whenever `!opts.remote_dns_resolve || opts.dns.is_empty()`
  (`openvpn/config.rs:130-132`). Therefore `remote_dns_resolve: true` + empty `dns`
  **silently resolves destination names on the host**, and `remote_dns_resolve: false`
  + configured `dns` **silently ignores the configured DNS** and leaks to the host
  resolver.
- `remote_dns()` filters invalid entries with `tracing::warn!` and only errors if all
  entries are invalid (`config.rs:134-150`); this warning is not a profile warning
  caught by the frontend's zero-warning gate, so invalid entries are silently skipped
  during `check`.
- `route.final` omitted defaults to the first outbound tag (`route.rs:217-223`); nothing
  prevents a config with an OpenVPN outbound from silently routing via `DIRECT` if the
  user placed `direct` first. The engine itself fails closed on tunnel failure
  (`openvpn/mod.rs:72-95,137-195`: every dial/associate goes through `tunnel()` first;
  errors propagate; no direct dial), but the design does not state or test that contract.

**Mitigation the implementation must have.**
1. Validate DNS policy in `parse_openvpn`:
   - `remote_dns_resolve: true` requires non-empty `dns` →
     `missing_required_field` at `$.outbounds[i].dns` (otherwise engine leaks to host
     resolver).
   - Non-empty `dns` requires `remote_dns_resolve: true` → `conflict` at
     `$.outbounds[i].remote_dns_resolve` (or at `dns`); never silently ignore.
   - `remote_dns_resolve: false` (the default) must emit a non-silent `notices` entry
     stating that destination names are resolved by the local resolver outside the
     tunnel. (Better default: enable remote DNS when `dns` is present, with explicit
     notice.)
2. Validate every `dns` entry against the engine's accepted grammar
   (`config/proxy/warn.rs:8-22`: plain IP, `IP:port`, `udp://...`, `tcp://...`), reject
   hostnames, bogus schemes, empty/duplicate entries, paths/fragments, overlong strings,
   and cap count; map failure to `$.outbounds[i].dns[j]` with `invalid_value`. Never rely
   on the engine's skip-and-warn behaviour.
3. Required runtime tests (loopback fake OpenVPN server + local echo server):
   - Unreachable/bad-auth server with `route.final = ovpn`: mixed/socks connection
     fails, no connection to `DIRECT`, no local echo hit; UDP associate fails; existing
     streams error after tunnel kill and new dials error, never fall through.
   - `remote_dns_resolve: true` + `dns: [...]`: every destination lookup is sent through
     the tunnel DNS; no host resolver query observed.
   - `check` fails for bad CA/static-key/cert-key configs and `run` aborts before engine
     startup (keep the `build_outbound` dry-run gate; add negative tests).
4. Add a non-silent notice/conflict for the `route.final`-omitted-with-`DIRECT`-first
   hazard when an openvpn outbound is present, or document the sing-box default and test
   it; never auto-inject `DIRECT` into selector/urltest groups or overwrite a group
   member on tunnel failure.

---

## P1

### P1-1 — Path traversal / arbitrary file read in all `*_path` fields

**Risk.** `parse_pem_or_path` (`outbounds.rs:3514-3539`) routes `ca_path`,
`certificate_path`, `key_path`, `tls_auth_path`, `tls_crypt_path`, `tls_crypt_v2_path`
through `read_pem_file` (`tls_transport.rs:93-122`), which:
- accepts absolute paths verbatim (`/etc/shadow`, `/proc/...`);
- joins relative paths to `base_dir` without canonicalization, so `../../...` escapes `-D`;
- follows symlinks;
- calls `read_to_string` with no regular-file check and no size cap (FIFO/blocking device
  can hang; `/dev/zero` can exhaust memory);
- inlines contents into the generated RawConfig/YAML (secret/PEM material in memory).

**Mitigation the implementation must have.**
1. Resolve against a canonicalized `base_dir`; canonicalize the candidate (or use
   `open` + `O_NOFOLLOW`/`fstat`) and require the resolved path `starts_with(canonical_base)`.
   Reject `..` components and absolute paths outside the base directory (allow absolute
   only if inside base dir; document the rule).
2. Require a regular file (`metadata.is_file()`), reject symlinks/devices/FIFOs, and read
   with a strict bound (e.g. 1 MiB for CA/cert/key, 4 KiB for static keys); reject
   invalid UTF-8; include only the configured path in diagnostics, never file contents.
3. Apply the same confinement to the existing TLS `read_pem_file` callers so OpenVPN does
   not remain a weaker path than other outbounds.
4. Required tests: `../` escape, absolute path outside base dir, symlink pointing outside,
   FIFO/device-like path, oversized file, and valid in-base relative path.

### P1-2 — X.509 v1/v2 acceptance scope is broad, implicit, and unguarded

**Risk.** Engine `tls.rs`:
- `is_legacy()` (`tls.rs:128-135`) treats any v1/v2 certificate (or parse failure) as
  legacy; `CaOnly::verify_server_cert` (`tls.rs:44-58`) switches the **entire chain** to
  the manual verifier if **any** leaf/intermediate/root is pre-v3.
- `verify_legacy_chain` (`tls.rs:347-416`) does CA-only signature/validity chaining with
  no hostname/SAN binding, no revocation (CRL/OCSP), and the trust root is exempt from
  EKU and basic-constraints checks (`check_common` root call `tls.rs:379-381`), so a v1
  CA with no extensions is accepted as a trust anchor. Intermediates still require CA
  basic constraints (`check_issuer`, `tls.rs:210-235`).
- `config()` (`tls.rs:424-437`) accepts any number of roots from the `ca` bundle as trust
  anchors; the design imposes no single-CA pinning and no per-outbound opt-in. Every
  OpenVPN outbound gets the legacy fallback implicitly, including configs that did not
  ask for vpngate-style v1 support.

**Mitigation the implementation must have.**
1. Require a dedicated, pinned CA per outbound: validate `ca`/`ca_path` contains exactly
   one CERTIFICATE PEM block (reject multi-root bundles/multiple certificates with
   `invalid_value` at `$.outbounds[i].ca`/`ca_path`; cap size). This keeps the v1 trust
   anchor scope to the single configured CA and prevents accidental public-bundle trust.
2. Emit an explicit non-silent `notices` entry and README disclosure that pre-v3
   certificates are accepted through the manual CA-only verifier (no hostname binding, no
   revocation), and that this applies to all `openvpn` outbounds. Ensure no
   `insecure`/`skip-cert-verify`/`tls` alias exists (ObjectCursor `unknown_field` tests).
3. Required tests: v1 leaf signed by the configured CA → accepted; v1 leaf signed by a
   different CA → rejected; expired v1 leaf → rejected; v1/v2 intermediate → rejected;
   unknown critical extension → rejected; all-v3 chain still validates via webpki/EKU/
   name rules; v1 client cert/key SPKI match accepted and mismatch rejected; certificate
   without key / key without certificate → `missing_required_field`.
4. If engine ever adds an opt-in flag for legacy certs, frontend must default it off and
   expose an explicit field; until then record this as a known engine boundary.

### P1-3 — Credential/static-key handling in config and diagnostics

**Risk.** `parse_openvpn` places `password`, `username`, client `key` PEM, `ca`, and
`tls_auth`/`tls_crypt`/`tls_crypt_v2` static keys verbatim into the in-memory RawConfig
map/YAML (`outbounds.rs:3794-3877`), which the runner passes to
`Control::reload_profile_as`; no tests assert secret non-disclosure. Engine build errors
currently do not echo secret material, but the contract is untested and future error
paths or `Debug` formatting can leak. `peer_info` values and `username` are also
user-supplied sensitive data.

**Mitigation the implementation must have.**
1. Enforce a secret-hygiene rule: diagnostics/notices/`check --json`/stderr/logs only
   carry `{path, code, generic message}` for secret fields; never log/format RawConfig,
   YAML, `ProxyDef`, or Option maps containing secrets. When mapping an engine
   `BuildError` into a diagnostic, for `openvpn` secret-bearing failures
   (`ca`/`certificate`/`key`/`tls_auth`/`tls_crypt`/`tls_crypt_v2`) emit a generic
   message plus JSONPath instead of forwarding arbitrary engine text (or redact known
   secret substrings).
2. Required regression tests using unique sentinel strings in `password`, `username`,
   `key` PEM, `tls_auth`, `tls_crypt`, `tls_crypt_v2`, and `peer_info` values, across
   both valid and error configs: assert sentinels never appear in
   `translate_and_validate` diagnostics/notices, `sing-box check` stdout/stderr,
   `check --json`, or `run` logs.
3. Keep `_path` read errors path-only (already does) and ensure example configs use
   obvious placeholders (`examples/openvpn.json` does).

### P1-4 — Pushed route/DNS/redirect/credential options are trusted without a locked contract

**Risk.** Engine `push.rs:114-162` accepts server-pushed `route`, `route-ipv6`,
`dhcp-option DNS`, `redirect-gateway`, `block-ipv6`, `data-ciphers`, `cipher`,
`auth-token`, `auth-token-user`, `ifconfig*`, `peer-id`, `ping`, `ping-restart`, and
merge up to three `push-continuation` segments. Current engine behaviour:
- `tunnel.rs:104-112` logs pushed prefixes/routes/dns/redirect/block-ipv6;
- `tunnel.rs:113-122` builds the stack from pushed `ifconfig` addresses only
  (`push.prefixes`), not pushed routes;
- `RemoteDns::new(config.dns...)` (`tunnel.rs:138`) uses only client-configured DNS —
  pushed `dhcp-option DNS` is parsed/logged but not applied;
- pushed `redirect-gateway`/`block-ipv6` are logged but not applied;
- pushed `data-ciphers`/`cipher` feed negotiation (P0-1 downgrade);
- pushed `auth-token`/`auth-token-user` replace username/password in memory
  (`control.rs:416-424`); pushed `ping`/`ping-restart` are used when client left them
  unset (`tunnel.rs:182-191`).

So current route/DNS-hijack exposure is limited to tunnel-internal `ifconfig` addresses
and cipher/credential rotation, but the safety property is incidental and untested.

**Mitigation the implementation must have.**
1. Lock the invariant with an end-to-end fake-server test that pushes `route 0.0.0.0
   0.0.0.0`, `route-ipv6 ::/0`, `redirect-gateway def1`, `block-ipv6`, and
   `dhcp-option DNS 10.0.0.53`: assert host routing/interface state is unchanged, no OS
   DNS change occurs, and client traffic/DNS uses only the client-configured `dns` list
   (pushed DNS never used). Also push a malicious/odd `ifconfig` prefix and verify no
   traffic escapes the tunnel.
2. Frontend must never use server-pushed values to synthesize config; require explicit
   client `remote_dns_resolve` + `dns` (P0-2); document that pushed routes/DNS/redirect
   are ignored by this engine and keep that boundary if engine changes.
3. Document `auth-token` rotation as accepted OpenVPN behaviour, ensure rotated
   credentials are never logged (P1-3 test), and keep `peer_info` injection closed (P2-1).
4. Mark real-server push behaviour in README `UNVERIFIED` unless tested against a real
   vpngate server; the fake-server test is mandatory before ship.

---

## P2

### P2-1 — `peer_info` and credential strings allow newline/`=` injection into IV_* lines

**Risk.** `outbounds.rs:3765` accepts any string map. Engine `keys.rs:299-323` formats
each entry raw as `key=value\n` and only filters exact reserved names (`IV_VER` is used
from the map; `IV_PROTO`/`IV_CIPHERS`/`IV_LZO` are filtered by exact key). A key such as
`x\nIV_PROTO=99` or a value containing `\n` injects extra control/peer-info lines,
allowing spoofing of advertised protocol/cipher lines to servers and log/format injection.
`username`/`password` are sent length-prefixed, but NUL/CR/LF can still corrupt server
interoperability/logging.

**Mitigation.** Validate `peer_info` keys with a strict pattern (e.g.
`^[A-Za-z0-9_]+$`, max 64 bytes), values printable without CR/LF/NUL/`=` (max 255),
reject reserved `IV_PROTO`/`IV_CIPHERS`/`IV_LZO` (and decide/document `IV_VER`), cap
entry count (e.g. 32); reject NUL/CR/LF in `username`/`password` or escape/refuse
explicitly; map errors to `$.outbounds[i].peer_info` (or key path). Add tests that
injected newline/reserved keys fail `check`.

### P2-2 — Weak legacy `auth` and `comp_lzo` combinations are not gated

**Risk.** `outbounds.rs:159` allows `MD5` and `SHA1`; engine `keys.rs` implements MD5
HMAC manually and marks SHA1 legacy. `comp_lzo: true` (`outbounds.rs:3817-3820`) makes
the engine advertise `IV_LZO=1` and decompress server data (`tunnel.rs:248-268`); CBC
plus compression is a VORACLE-class risk, and comp-lzo is deprecated in OpenVPN 2.6.

**Mitigation.** Default `auth` to `SHA256` (explicitly emitted or tested against
engine default). Reject `MD5` with `invalid_value`/`unsupported_value` (or require an
explicit legacy opt-in flag) and emit a non-silent notice for `SHA1`. Reject
`comp_lzo: true` when any CBC cipher is allowed in the effective policy (`conflict`),
allow only with AEAD policy plus a notice; test enum/default/conflict and that
`comp_lzo` is only emitted when true.

### P2-3 — Cipher/policy consistency, default mismatch, MTU range, v2 key format

**Risk.**
- `cipher` is optional; engine defaults empty cipher to `AES-128-GCM`
  (`config/openvpn.rs:87-90`), while `data_ciphers[0]` drives the options string
  (`config.rs:167,182`) and empty pushed replies return `self.cipher` (`config.rs:221-223`)
  — inconsistent negotiation/advertisement.
- `mtu` validated `40..=65535` (`outbounds.rs:3753-3762`) but engine clamps to
  `1280..=65495` (`config.rs:17-19,197`) silently.
- `tls_crypt_v2` design says "static-key text/path", but engine expects a
  `-----BEGIN OpenVPN tls-crypt-v2 client key-----` PEM with wrapped key
  (`config.rs:71-96`); wrong label is only caught by the dry-run build, with a generic
  `$.outbounds[i]` diagnostic.

**Mitigation.** Emit explicit default `cipher`/`data-ciphers` (P0-1), require/normalize
`cipher == data-ciphers[0]`, validate `mtu` to the engine range (`engine_unsupported` /
`invalid_value` outside `1280..=65495`, or notice when clamping; tests), validate
`tls_crypt_v2` label/format in frontend or map the dry-run error to
`$.outbounds[i].tls_crypt_v2` with a specific message; add tests for each.

### P2-4 — `server` input validation is minimal

**Risk.** `server` is only trimmed and checked non-empty (`outbounds.rs:3576-3588`);
whitespace inside, control characters/NUL, absurd length, or bracketed IPv6 edge forms
are passed to engine `Address::new`. Port 0 is rejected by engine parse (`port == 0` in
`config/openvpn.rs:73-75`), but the frontend should fail closed and report the exact
field.

**Mitigation.** Validate `server` as an IP literal or DNS hostname (no whitespace,
control chars, NUL, or `/`; length ≤ 253; accept IPv6 literal without/with brackets as
intended), reject `server_port == 0` at `$.outbounds[i].server_port`; bound lengths of
`server`/`username`/`password`; tests for blank, whitespace, NUL, malformed host, port 0.

### P2-5 — `tls_auth` without `key_direction` has implicit bidirectional semantics

**Risk.** Engine `Wrap::auth` (`wrap.rs:115-123`) treats an absent direction as slot 0
for both send and receive, whereas typical OpenVPN client configs use direction 1; a
silent mismatch causes handshake failure (not a security leak, but a correctness trap).
Design allows `key_direction` optional with no notice.

**Mitigation.** Document/emit a notice when `tls_auth` is set without `key_direction`
that the engine uses bidirectional slot-0 mode; test direction `"0"`, `"1"`, and omitted
against the engine vectors; consider requiring `0|1` for `tls_auth` (design decision)
and keep the existing conflict when `key_direction` is set without `tls_auth`.

---

## P3

### P3-1 — Dry-run build errors should map to the responsible OpenVPN field path

`lib.rs:504-526` reports all `build_outbound` failures at the outbound object path
(`$.outbounds[i]`). Add frontend pre-validation or error-prefix mapping so bad
`ca`/`certificate`/`key`/`tls_auth`/`tls_crypt`/`tls_crypt_v2` content reports the exact
JSONPath (and generic, non-secret message per P1-3). Test each invalid PEM/key path.

### P3-2 — README / example / UNVERIFIED scope

- Ensure `examples/openvpn.json` is exercised by a `check` test and contains only
  obvious placeholders.
- README/report must mark UNVERIFIED: real vpngate server interop (v1 cert path,
  tls-auth/crypt-v2, CBC servers, TCP mode, comp_lzo interop), pushed option behaviour
  against a real server, and long-running rekey/keepalive behaviour. The fake-server
  tests in P0-2/P1-4 do not substitute for real vpngate validation.
- Document that `format` preserves secrets in-place by design and that `_path` fields are
  confined to `-D` after P1-1.

### P3-3 — Keep the engine read-only boundary explicit

Record that `crates/proxy/src/openvpn/{config,tls,push}.rs` is read-only in this
release: P0-1/P0-2/P1-2/P1-4 mitigations are frontend validation + tests + documentation,
not engine patches. If the engine later changes negotiation/legacy-cert/DNS behaviour,
re-run the P0/P1 regression tests.

---

## Required regression matrix (minimum)

1. **Cipher policy**: defaults emitted; `cipher`/`data_ciphers[0]` conflict; CBC opt-in
   notice; CBC fallback rejected; fake server push CBC against AEAD-only config fails;
   fake server push unknown cipher cannot select CBC fallback.
2. **DNS/fail-closed**: `remote_dns_resolve`/`dns` consistency errors; invalid DNS entry
   exact JSONPath; no host-resolver lookup when remote DNS configured; tunnel unreachable
   → connection/associate error with no DIRECT/local-echo hit; tunnel kill mid-session.
3. **Cert scope**: v1 leaf accepted only when signed by the single configured CA; wrong CA,
   expired, v1 intermediate, unknown critical extension rejected; v3 chain unchanged;
   client cert/key mismatch rejected; multi-cert CA rejected; bad PEM/static key fails
   `check` at field path.
4. **Path confinement**: `../`, absolute outside base, symlink escape, FIFO/oversized
   file rejected; in-base relative path accepted.
5. **Secret hygiene**: sentinel secrets never appear in diagnostics/notices/`check --json`/
   stderr/logs on success or failure.
6. **Pushed options**: fake server pushes routes/DNS/redirect/block-ipv6/malicious
   ifconfig; client DNS and host routing unchanged; credential rotation not logged.
7. **Input hygiene**: `peer_info` newline/reserved-key injection rejected; server/port/
   MTU bounds; `key_direction` 0/1/omitted; `tls_crypt_v2` label.

## Confirmed engine boundaries (do not regress)

- Engine OpenVPN dial/associate/resolve_udp all require a live tunnel first; tunnel
  failure returns an error rather than dialing direct (`openvpn/mod.rs:72-95,137-195`),
  and `SessionSlot` drops cancelled tunnels (`Tunnel::usable` checks `stop`).
- Pushed `route`/`route-ipv6`/`dhcp-option DNS`/`redirect-gateway`/`block-ipv6` are
  currently parsed/logged but not applied to the host stack or DNS (`tunnel.rs:104-122,
  138`); lock with P1-4 tests.
- Legacy certificate verification enforces validity, signature algorithms, unknown
  critical extensions, intermediate CA constraints, and CA anchoring
  (`tls.rs:166-235,241-311,347-416`), but has no hostname binding or revocation and
  accepts v1 roots — scope with P1-2.
