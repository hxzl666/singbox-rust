# Hermes independent code review — singbox-rust v0.2.2 OpenVPN outbound

Date: 2026-12-20
Reviewer: Hermes (independent of implementation)
Scope reviewed:
- `crates/singbox-config/src/outbounds.rs` (`parse_openvpn`, `parse_pem_or_path`, dialect/dialer handling, dispatch)
- `crates/singbox-config/src/tls_transport.rs` (`read_pem_file` and callers)
- `crates/singbox-config/src/lib.rs` (dry-run engine-error mapping, notice plumbing)
- `crates/singbox-config/tests/v022_openvpn.rs`
- `examples/openvpn.json`
- `README.md` §OpenVPN and `SPEC.md` §10 addendum
- Read-only engine reference: `../concord-openclash/src/concord/crates/config/src/proxy/openvpn.rs`,
  `crates/proxy/src/openvpn/{config,tls,keys,wrap,tunnel}.rs`, `crates/config/src/proxy/{parse,warn}.rs`
- Prior spec review: `reports-v022/hermes-spec.md`

Method: code inspection plus black-box probes against `target/debug/sing-box`
(0.2.2-rust, `with_openvpn`) and `cargo test --offline -p singbox-config --test v022_openvpn`
(14/14 passed, 0.03s). No code was modified.

---

## Verdict

**CHANGES REQUIRED before ship.**

| Severity | Count |
|---|---:|
| P0 (ship-blocker: exploitable downgrade/leak) | **0** |
| P1 (must fix before shipping) | **3** |
| P2 (hardening / required regression coverage) | **7** |
| P3 (follow-up / documentation / diagnostics) | **6** |

The two original P0s are fixed at the frontend/engine-boundary level that the
frontend can control: the explicit cipher policy is now emitted and consistent,
and `remote_dns_resolve`/`dns` are mutually consistent with literal-IP validation.
One prior P1 remains unmitigated (path confinement), one P1 mitigation was
only partially applied (legacy-certificate scope/single-CA pinning), and the
"non-silent notice" mechanism that underpins several mitigations is dead in the
CLI (notices are computed but never printed in `check`, `check --json`, or `run`).

---

## P1 findings

### P1-R1 — Frontend security notices are never surfaced by the CLI (`check`, `check --json`, `run`)

**Evidence.**
- `crates/singbox-config/src/lib.rs:371-375` collects notices;
  `crates/singbox-config/src/lib.rs:462-470` returns them only in the library
  `TranslatedConfig.notices` field.
- `bins/sing-box/src/main.rs:78-97`: `check` matches `Ok(_)` and discards the
  value; JSON output only contains `{"ok":true,"errors":[]}`
  (`main.rs:81`) and text output prints only `OK` (`main.rs:83`).
- `bins/sing-box/src/runner.rs` never reads `TranslatedConfig.notices`
  (only `yaml`/`remote_rule_sets`/`log` are consumed).
- `README.md:84-88` explicitly promises: CBC accepted "(with a `check` notice)"
  and "with remote DNS off, `check` prints a notice."

**Observed probes** (all configs valid, built binary):
- `remote_dns_resolve: false` (local-DNS notice): rc=0, stdout/stderr `OK`, JSON
  `{"ok":true,"errors":[]}`.
- `cipher: AES-256-CBC` (CBC legacy notice): same, no notice.
- `auth: MD5` (legacy-auth notice): same, no notice.
- `tls_auth` without `key_direction` (slot-0 notice): same, no notice.

**Impact.** The "non-silent notice" requirement from the prior review is not met
for users: P0-1 CBC opt-in, P0-2 local-resolver disclosure, P2-2 legacy auth, and
P2-5 slot-0 `tls_auth` are all effectively silent in the actual CLI. Tests pass
because they only inspect `TranslatedConfig.notices` in the library
(`tests/v022_openvpn.rs:329-335, 371-375, 482-491`).

**Fix.** Print notices to stderr (or a `notices` array in `--json`) in
`run_check`, and log them at startup in `run`; otherwise do not rely on notices
as a security mitigation.

### P1-R2 — Path confinement (prior P1-1) remains open: absolute paths, `..`, and symlinks outside base are read

**Evidence.**
- `crates/singbox-config/src/tls_transport.rs:99-103`: absolute paths are taken
  verbatim; relative paths are only `base_dir.join(path_str)` (no lexical
  rejection of `..`, no canonicalization).
- `crates/singbox-config/src/tls_transport.rs:108-134`: `std::fs::metadata`
  follows symlinks and only rejects non-regular files / >1 MiB; no
  `canonicalize` + `starts_with(base_dir)` and no `O_NOFOLLOW`.
- `crates/singbox-config/src/tls_transport.rs:135`: `read_to_string` re-opens the
  path after the metadata check (TOCTOU window; swap to FIFO/device/oversized
  file between calls).
- `crates/singbox-config/src/outbounds.rs:3516-3539` routes all OpenVPN
  `*_path` fields through this helper and inlines the content into the
  generated RawConfig/YAML.
- `crates/singbox-config/tests/v022_openvpn.rs:165-186` tests only a valid
  in-base relative path; there are no tests for `../`, absolute outside base,
  symlink escape, FIFO/device, oversized file, or invalid UTF-8.
- `SPEC.md:768-770` and `reports-v022/REPORT.md:30-34` explicitly accept this as
  "partial, by design"; the prior review's P1-1 required base-dir confinement.

**Observed probes** (with `-D .hermes_probe`):
- Absolute `ca_path: /tmp/outside_ca.pem` outside base: `check` rc=0.
- Symlink `link_ca.pem -> /tmp/outside_ca.pem` in base dir: `check` rc=0.
- FIFO path: correctly rejected (`PEM path "fifo.pem" is not a regular file`).
- 1 MiB+10 file: correctly rejected (`exceeds the 1 MiB limit`).
- Relative traversal `../examples/openvpn.json`: read and then rejected only by
  engine PEM parsing (file was still read).

**Fix.** Either enforce canonicalized base-dir confinement and reject symlinks
(`open` + `fstat`/`O_NOFOLLOW`, regular file + size cap on the opened fd), or
explicitly change the threat model in SPEC/README and add the required negative
tests. At minimum the guards that do exist (FIFO/size) are untested.

### P1-R3 — Legacy-certificate scope (prior P1-2): frontend single-CA pinning not implemented; README understates engine name-check behaviour

**Evidence.**
- `crates/singbox-config/src/outbounds.rs:3734-3741`: only checks that `ca`/`ca_path`
  produced some non-`None` string; no PEM block count, no rejection of multi-CERT
  bundles, no size/certificate validation.
- Engine accepts any number of PEM certificates as roots:
  `../concord-openclash/src/concord/crates/proxy/src/openvpn/tls.rs:580-603`
  (`pem_slice_iter` + `add_parsable_certificates`).
- Engine `CaOnly::verify_server_cert`
  (`../concord-openclash/src/concord/crates/proxy/src/openvpn/tls.rs:46-60`)
  switches the whole chain to `verify_legacy_chain` if any leaf/intermediate/root
  is pre-v3, and even for an all-v3 chain it maps
  `NotValidForName`/`NotValidForNameContext` to `Ok` (`tls.rs:50-57`).
  The engine comment at `tls.rs:25-30` notes legacy path has "no host name".
- `README.md:88-91` says "Pre-v3 (v1/v2) server certificates ... no hostname
  binding or revocation — pin a dedicated CA per outbound"; it does not disclose
  that all-v3 chains also ignore hostname mismatch, and "pin a dedicated CA" is
  advice only, not enforced.
- No frontend notice and no tests for v1 cert acceptance/rejection, wrong CA,
  expired cert, v1 intermediate, multi-cert CA, client cert/key SPKI mismatch
  (`tests/v022_openvpn.rs` has none).

**Observed probe.** `ca` = duplicate of the example CA PEM (two CERTIFICATE
blocks): `check` rc=0.

**Impact.** With a multi-root `ca` bundle, any trust anchor in the bundle is
accepted (and hostname mismatches are ignored by the engine for all chains).
The frontend mitigation required by the prior review (exactly one CERTIFICATE
PEM block per OpenVPN outbound) is absent.

**Fix.** Validate exactly one `CERTIFICATE` PEM block in `ca`/`ca_path` (reject
multi-root bundles at `$.outbounds[i].ca`/`.ca_path`), emit the pre-v3/CA-only
disclosure as a notice, and correct README to state that hostname binding is not
enforced for any chain in this engine build.

---

## P2 findings

### P2-R4 — `route.final` omitted with `DIRECT` first beside an `openvpn` outbound routes direct silently

**Evidence.**
- `crates/singbox-config/src/route.rs:195-224`: when `route.final` is absent/empty,
  `MATCH,<first outbound>` is emitted (first tag); no special case or notice for
  `openvpn`.
- `crates/singbox-config/src/lib.rs:188-197`: when top-level `route` is omitted,
  same first-outbound default.
- No reference to openvpn in `route.rs` (grep confirmed).
- Prior review P0-2 mitigation item 4 explicitly required a non-silent
  notice/conflict for this hazard or documenting/testing it.

**Observed probe.** Outbounds `[direct, openvpn]` with `"route": {}`: `check`
rc=0 with no error and no library notice generated.

**Fix.** When a config contains an `openvpn` outbound and `route.final` is absent
(or the default final resolves to `direct`), add a notice/conflict as designed;
document the default and add a regression test.

### P2-R5 — Mandatory runtime fake-server / no-leak / pushed-option tests are absent

**Evidence.**
- `crates/singbox-config/tests/v022_openvpn.rs` has only configuration-translation
  tests (14 tests); there is no local OpenVPN fake server, no loopback traffic
  test, no tunnel-kill test, no host-DNS-leak observation, and no pushed
  `route`/`route-ipv6`/`dhcp-option DNS`/`redirect-gateway`/`block-ipv6` test.
- Prior review P0-2 mitigation 3 and P1-4 mitigation 1/4 called these runtime
  tests mandatory before ship.
- `SPEC.md:766-768, 775-776` acknowledges the runtime tests are missing and
  points to README UNVERIFIED; `README.md:99-109` UNVERIFIED mentions only
  "OpenVPN servers" interop generally, not pushed-option handling or tunnel-down
  fail-closed behavior.

**Fix.** Add the fake-server tests (or explicitly block release on them), and
name pushed-option/tunnel-down behaviour in README UNVERIFIED.

### P2-R6 — Legacy auth/compression gating is weaker than the prior spec (MD5 accepted; `comp_lzo`+AEAD has no notice)

**Evidence.**
- `crates/singbox-config/src/outbounds.rs:3719-3724`: `MD5` and `SHA1` are
  accepted with only a notice; prior review P2-2 required rejecting `MD5` with
  `invalid_value`/`unsupported_value` or requiring an explicit opt-in flag.
- `crates/singbox-config/src/outbounds.rs:3725-3732`: `comp_lzo: true` with an
  AEAD policy is accepted with no notice at all; prior P2-2 required an AEAD
  policy *plus a notice*.
- Both notices are invisible in the CLI (P1-R1).

**Fix.** Reject MD5 (or gate behind explicit legacy opt-in), emit a notice for
`comp_lzo` even with AEAD, and surface notices (P1-R1).

### P2-R7 — DNS validator rejects valid bare IPv6 literals accepted by the engine; duplicates not rejected

**Evidence.**
- `crates/singbox-config/src/outbounds.rs:3902-3924`: extracts host by
  `host_port.rsplit_once(':')` and treating the suffix as a port whenever it
  parses as `u16 > 0`. For a bare IPv6 literal (`2606:4700:4700::1111`), the
  suffix `1111` is parsed as port, leaving `2606:4700:4700:` which fails
  `IpAddr::parse`.
- Engine grammar (`../concord-openclash/src/concord/crates/config/src/proxy/warn.rs:8-22`)
  accepts bare IPv6 via `SocketAddr::from_str` fallback to
  `IpAddr::from_str(rest.trim_matches(['[', ']']))` port 53.
- `crates/singbox-config/src/outbounds.rs:3895-3901` caps count at 8, but no
  duplicate rejection (prior P0-2 mitigation 2 asked rejects duplicates).

**Observed probe.** `remote_dns_resolve: true`, `dns: ["2606:4700:4700::1111"]`
→ rc=1 `invalid_value` at `$.outbounds[0].dns[0]`; bracketed
`"[2606:4700:4700::1111]:53"` → rc=0.

**Fix.** Parse with `std::net::SocketAddr`/`IpAddr` directly (mirroring
`wireguard_dns`) rather than heuristic port splitting; add bare/bracketed IPv6,
`IP:port`, `udp://`/`tcp://`, duplicate, and bad-port tests.

### P2-R8 — Explicit empty `data_ciphers` silently becomes the default AEAD policy instead of failing validation

**Evidence.**
- `crates/singbox-config/src/outbounds.rs:3625-3637`: `data_ciphers` filters out
  empty/whitespace entries after `:` splitting and retains `Vec::new()` when the
  user supplied `[]` or `[""]`/`[":"]`; no diagnostic.
- `crates/singbox-config/src/outbounds.rs:3651-3660`: `(None, empty)` falls into
  the default AES-256-GCM policy branch.
- Prior review P0-1 mitigation 3 explicitly required: "reject empty
  `data_ciphers` arrays after splitting."
- Related: invalid `data_ciphers` entries are reported at
  `$.outbounds[i].data_ciphers` (parent path) rather than the offending entry
  index (`outbounds.rs:3631` passes key `"data_ciphers"` with no index).

**Observed probes.** `data_ciphers: []` and `data_ciphers: [""]` (with no
`cipher`) both rc=0, silently using defaults.

**Fix.** If `data_ciphers` is present, require at least one valid entry after
splitting; report invalid entries at `$.outbounds[i].data_ciphers[j]`.

### P2-R9 — `server` validation still accepts malformed host strings; username/password lengths unbounded

**Evidence.**
- `crates/singbox-config/src/outbounds.rs:3579-3604`: only checks non-blank,
  length ≤253, and absence of whitespace/control/`/`. It does not validate IP
  literal or DNS hostname grammar; `user@host?x`, `[]`, `:`, arbitrary punctuation
  pass. Engine `Address::new` treats any non-IP as a `Domain` verbatim
  (`../concord-openclash/src/concord/crates/common/src/addr.rs:15-26`), so these
  become unresolvable domains rather than being rejected at the field.
- `crates/singbox-config/src/outbounds.rs:3820-3832`: username/password only
  reject CR/LF/NUL; no length bound (prior P2-4 asked bounding lengths).
- Prior P2-4 required IP literal or DNS hostname validation (and port 0 reject;
  port 0 is handled by `req_port` in `cursor.rs:158-174`).

**Observed probe.** `server: "user@host?x"` → `check` rc=0.

**Fix.** Validate `server` as IP literal (with/without brackets) or RFC-1123
hostname (letters/digits/hyphen/dot, label bounds), reject malformed punctuation;
cap credential lengths.

### P2-R10 — Required regression matrix is largely missing

**Evidence** in `crates/singbox-config/tests/v022_openvpn.rs`:
- No tests for `read_pem_file` guards: FIFO/device, >1 MiB, symlink escape,
  absolute path, invalid UTF-8, `../` (only valid relative path at :165-186).
- No v1/v2 certificate tests, multi-CA rejection, client cert/key SPKI mismatch
  (prior P1-2/P1-3 matrix).
- Sentinel secret test (`:452-479`) covers only `ca`, `password`, `peer_info`,
  `tls_auth` in library diagnostics/notices; it does not cover `username`,
  `certificate`, `key`, `tls_crypt`, `tls_crypt_v2`, nor CLI `check` stdout/stderr,
  `check --json`, or `run` logs.
- No fake-server tests (P2-R5).
- No test for empty `data_ciphers` (P2-R8), bare IPv6 DNS (P2-R7),
  `route.final`-omitted/DIRECT-first (P2-R4), `comp_lzo`+AEAD notice (P2-R6),
  `server` malformed host (P2-R9), `tls`/`insecure`/`skip_cert_verify` alias
  rejection (only `bogus_field`/`port`/`multiplex` at :273-296), or automated
  `examples/openvpn.json` check.

**Fix.** Add the regression matrix from `reports-v022/hermes-spec.md` §"Required
regression matrix" and a CLI-level test for `check`/`check --json` notice output
and secret non-disclosure.

---

## P3 findings

### P3-R11 — SPEC MTU table disagrees with implementation and its own mitigation section

- `SPEC.md:748` says `mtu` is `u32 40..=65535` with mapping just `mtu`.
- Implementation enforces `1280..=65495` (`crates/singbox-config/src/outbounds.rs:3862-3871`),
  matching engine clamp (`proxy/src/openvpn/config.rs:17-19,173-197`).
- `SPEC.md:772` and `README.md:75` (no range documented) also inconsistent.
- Fix: update SPEC table/README to `1280..=65495` and note engine default 1500.

### P3-R12 — `_path` relative-path documentation says "config directory" but CLI resolves against `-D` (default cwd)

- `README.md:63-64`: "_path files are read and inlined at `check` time relative to
  the config directory".
- `SPEC.md:741`: "relative to config dir".
- Actual: `bins/sing-box/src/main.rs:62-69` computes `base_dir` from
  `opts.directory` (`-D`, default `.`) and passes that to
  `translate_and_validate`; `resolve_config_path` resolves `-c` against `-D`.
- Observed: config in `.hermes_probe/cfg_rel_nod.json` with `ca_path:
  "link_ca.pem"` (file beside config) run as `check -c .hermes_probe/cfg_rel_nod.json`
  without `-D` fails `No such file or directory`; with `-D .hermes_probe` it
  passes.
- Fix: document base as `-D`/working directory (and align with the rest of the
  config translator).

### P3-R13 — Dry-run/engine errors all map to `$.outbounds[i]`; `_path` tls_crypt_v2 reports inline key; duplicate `ca` diagnostic

- `crates/singbox-config/src/lib.rs:505-532`: every `build_outbound` failure for
  OpenVPN becomes a generic message at `base_path` (`$.outbounds[i]`) regardless
  of whether the failure is CA, cert, key, static key, or cipher/auth
  (prior P3-1 requested exact field mapping/useful generic message).
- `crates/singbox-config/src/outbounds.rs:3805-3813`: `tls_crypt_v2` label error
  is always reported at `$.outbounds[i].tls_crypt_v2` even when the value came
  from `tls_crypt_v2_path`.
- `crates/singbox-config/src/outbounds.rs:3734-3741`: after `ca_path` read fails,
  `ca` is `None`, so a second `missing_required_field` at `$.outbounds[i].ca` is
  emitted in addition to the `invalid_value` at `$.outbounds[i].ca_path`.
- Fix: pre-validate PEM/static-key format where feasible and/or map engine
  errors to the responsible field; suppress the secondary missing-`ca` error
  when `ca_path` was supplied and failed.

### P3-R14 — `tls_crypt_v2` validation checks only for the BEGIN marker substring

- `crates/singbox-config/src/outbounds.rs:3805-3813` accepts any string containing
  `-----BEGIN OpenVPN tls-crypt-v2 client key-----` (no END marker, base64, key
  length, or wrapped-key check). Engine validates fully at
  `proxy/src/openvpn/config.rs:71-96`; malformed input reaches engine dry-run and
  produces the generic outbound-level diagnostic (P3-R13).
- Fix: validate full PEM structure (BEGIN/END, base64, >256 bytes) in frontend
  with exact field path, or accept the generic dry-run error as designed and
  test it.

### P3-R15 — `peer_info` `IV_VER` override and minor field-mapping/documentation gaps

- `crates/singbox-config/src/outbounds.rs:3934-3951` allows `IV_VER` in
  `peer_info`; engine uses it as the advertised version line
  (`proxy/src/openvpn/keys.rs:305`) and filters it from the extra loop. Prior
  review P2-1 asked to decide/document `IV_VER`; it is neither rejected nor
  documented. No injection is possible (newlines/`=` are rejected).
- `peer_info` array values are joined with `", "` by frontend
  `opt_string_map` (`cursor.rs:451-500`) while engine `string_map` takes the
  first array item (`config/src/lenient.rs:449-464`); if arrays are intended,
  document/align.
- Engine `congestion()` accepts `bbr3` with fallback warning
  (`proxy/src/openvpn/config.rs:116-128`), frontend rejects it (`outbounds.rs:3952-3965`);
  SPEC says `cubic|reno|bbr`, so this is a documented subset — note it as an
  intentional narrowing if so.

### P3-R16 — README/SPEC scope details: `format` secret preservation, example check test, UNVERIFIED wording

- Prior P3-2 asked documenting that `sing-box format` preserves secrets in place
  by design; README/SPEC have no such statement (README §Usage shows format).
- `examples/openvpn.json` has obvious placeholder password (`:31`) and throwaway
  CA/static key, but no automated test runs `check` on it (REPORT.md:56-58 says
  manual CLI check only).
- `SPEC.md:775-776` says pushed-option handling and tunnel-down runtime behaviour
  are covered by "README UNVERIFIED"; `README.md:99-109` item 1 mentions only
  generic OpenVPN server interop, not those specific behaviours.
- Fix: add the documented note, an automated example check test, and name the
  pushed-option/runtime gaps in README UNVERIFIED.

---

## Mitigations verified as implemented (and mapping correctness)

- **P0-1 cipher policy (frontend): implemented and consistent with engine.**
  `outbounds.rs:3621-3696` normalizes enum values, emits explicit AEAD defaults
  (`AES-256-GCM` + `[AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305]`), pins
  `data-ciphers=[cipher]` when only `cipher` is given, sets `cipher=data_ciphers[0]`
  when only the list is given, rejects `cipher != data_ciphers[0]` with
  `conflict`, rejects CBC fallback (`unsupported_value`) and out-of-policy
  fallback (`conflict`). Engine negotiation only selects from non-empty
  `data_ciphers` or in-policy AEAD fallback (`proxy/src/openvpn/config.rs:162-199,214-274`).
  Residual gap: explicit empty list silently defaults (P2-R8); no fake-server
  negotiation test (P2-R5); CBC/legacy notices invisible (P1-R1).
- **P0-2 DNS consistency (frontend): implemented.** `outbounds.rs:3872-3894`
  rejects `remote_dns_resolve: true` + empty `dns` (`missing_required_field`),
  `dns` without `remote_dns_resolve: true` (`conflict`), validates literal
  IP/`IP:port`/`udp://`/`tcp://` grammar at `$.outbounds[i].dns[j]`, caps at 8,
  and generates local-DNS notice. Residual gaps: bare IPv6 false rejection and
  duplicates (P2-R7), notices invisible (P1-R1), runtime no-leak tests absent
  (P2-R5), `route.final` hazard (P2-R4).
- **P1-3 secret hygiene (engine-error mapping): implemented for generic build
  errors.** `lib.rs:510-517` maps all OpenVpn `build_outbound` failures to a
  generic non-secret message at the outbound path. Observed sentinel payloads in
  `ca`/`password`/`peer_info`/`tls_auth` produced no sentinel in
  `check --json` stdout/stderr. Residual gaps: tests only cover four fields and
  library notices (P2-R10); load_raw/quarantine/warning strings are forwarded
  verbatim at `lib.rs:363-388, 413-431` (currently engine OpenVPN parse errors
  do not quote secret values, but there is no regression test).
- **P1-1 partial guards implemented:** `read_pem_file` rejects non-regular files
  and files >1 MiB (`tls_transport.rs:108-134`); probes confirmed FIFO and
  oversized files rejected. Path confinement/symlink/TOCTOU remain open (P1-R2).
- **P2-1 injection guards implemented:** `outbounds.rs:3820-3832` rejects
  CR/LF/NUL in username/password; `outbounds.rs:3925-3951` enforces peer_info
  key charset/length, reserved `IV_PROTO`/`IV_CIPHERS`/`IV_LZO`, value printable
  length ≤255 with no CR/LF/NUL/`=`, count ≤32; matches engine raw formatting
  (`proxy/src/openvpn/keys.rs:299-322`). `IV_VER` remains allowed (P3-R15).
- **P2-3 items:** MTU range enforced in frontend (`outbounds.rs:3862-3871`,
  matches engine `1280..=65495`), `tls_crypt_v2` label checked (partial, P3-R14).
- **P2-5:** `tls_auth` without `key_direction` emits slot-0 notice
  (`outbounds.rs:3814-3818`) and test checks library notices — but CLI drops it
  (P1-R1).
- **Field mapping vs engine (`config/src/proxy/openvpn.rs:70-179`, `keys.rs:282-322`):**
  frontend emits `server`/`port`/`proto`/`cipher`/`data-ciphers`/
  `data-ciphers-fallback`/`auth`/`comp-lzo: "yes"`/`ca`/`cert`/`key`/`tls-auth`/
  `key-direction`/`tls-crypt`/`tls-crypt-v2`/`username`/`password`/`peer-info`/
  `ping`/`ping-restart`/`tran-window`/`handshake-timeout`/`mtu`/
  `ip-stack.congestion-controller`/`remote-dns-resolve`/`dns` and common dialer
  fields via `apply_dialer` (`outbounds.rs:1297-1318`; engine common fields
  `config/src/proxy/parse.rs:225-236`) — mappings are correct. Unknown fields
  are rejected by `cur.finish` (`outbounds.rs:3974-3975`) including `port`/`cert`
  aliases, `multiplex` rejected explicitly, `network` unknown by design;
  `detour` through shadowtls rejected via foldable list (tested in
  `v022_openvpn.rs:225-296`). `comp_lzo` string form matches engine
  (`openvpn.rs:125-128`). `key_direction` type/values match engine
  (`openvpn.rs:99-104`).
- **Tests:** `cargo test --offline -p singbox-config --test v022_openvpn`
  → 14 passed, 0 failed. `examples/openvpn.json` checks OK with the built
  `target/debug/sing-box` (0.2.2-rust).

---

## Suggested priority order

1. P1-R1 (surface notices in CLI/JSON/run) — otherwise several mitigations are
   effectively silent and README is false.
2. P1-R2 (path confinement or explicit threat-model change + tests).
3. P1-R3 (single-CA validation + correct hostname-binding disclosure).
4. P2-R4, P2-R5 (route.final hazard + mandatory fake-server/no-leak tests).
5. P2-R6..R10 (validation fixes and regression matrix).
