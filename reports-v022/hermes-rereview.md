# Hermes independent re-review — singbox-rust v0.2.2 OpenVPN outbound (post-rework)

Date: 2026-12-19 (UTC)
Reviewer: Hermes (independent of implementation)
Prior review: `reports-v022/hermes-review.md` (P0=0 P1=3 P2=7 P3=6)
Scope: rework disposition in `reports-v022/REPORT.md`, acceptance fixture in
`reports-v022/acceptance/`, and current sources:
`crates/singbox-config/src/{outbounds,tls_transport,lib,route}.rs`,
`bins/sing-box/src/{main,runner,cli}.rs`,
`crates/singbox-config/tests/v022_openvpn.rs`,
`bins/sing-box/tests/cli_tests.rs`, `examples/openvpn.json`, README §OpenVPN,
SPEC §10, plus read-only engine references in `../concord-openclash` and
rustls-pki-types 1.15.1.
Method: source inspection, comparison against prior findings and engine
behavior, and black-box probes against the built `target/debug/sing-box`
(0.2.2-rust, sha256 73a3adc3…, binary strings contain all rework notices).
Cargo was not run (per instruction; supplied results: singbox-config
6+18+6+25+14 pass, CLI openvpn_notices 2 pass). No source code modified.

---

## Verdict

**PASS — SHIP (gate met: P0=0 P1=0 P2=0 P3=9).**

| Severity | Count |
|---|---:|
| P0 | **0** |
| P1 | **0** |
| P2 | **0** |
| P3 | **9** |

All 3 P1, all 7 P2, and all 6 P3 findings from the prior code review have been
addressed in code, tests, or (where engine-bound / sandbox-bound) in explicitly
documented acceptance evidence with remaining gaps named in README UNVERIFIED.
No regression or security bypass of the prior fixes was found. Residual P3
items below are hardening/evidence-quality notes, none ship-blocking.

---

## Prior P1 disposition

### P1-R1 — Notices surfaced by CLI — **FIXED**

- `bins/sing-box/src/main.rs:83-119`: `check` text prints `[NOTICE] <n>` to
  stderr before `OK` (exit 0 unchanged); `check --json` returns
  `"warnings": translated.notices` plus alias `"notices"` (lines 88-97);
  error JSON carries empty `warnings`/`notices` arrays (`main.rs:106-111,
  122-139`).
- `bins/sing-box/src/runner.rs:150-154` prints `initial.notices` at startup;
  `runner.rs:335-339` prints `translated.notices` after a successful reload.
- Library merges outbound/route/inbound notices and Concord info warnings at
  `crates/singbox-config/src/lib.rs:374-378, 432-434`.
- Tests: `bins/sing-box/tests/cli_tests.rs:663-733`
  (`cli_check_openvpn_notices_visible_and_secrets_hidden`, checks text + JSON
  + alias + secret non-echo) and `cli_tests.rs:735-775`
  (`cli_run_openvpn_notices_at_startup`).
- Probe (`check --json` on route-omitted direct-first config): warnings array
  contains both the CA-only notice and the `route.final is omitted` notice,
  `notices` equals `warnings`, rc=0.

### P1-R2 — Path confinement — **FIXED (revised threat model, documented + tested)**

- `crates/singbox-config/src/tls_transport.rs:122-249`:
  - Relative paths canonicalized and required to `starts_with(canonical
    base_dir)`; `..` traversal and symlink escape rejected
    (`tls_transport.rs:139-163`). Applies to OpenVPN and TLS callers because
    all use the shared helper (`tls_transport.rs:807-812`, etc.).
  - Absolute paths allowed as explicit config text; OpenVPN callers pass
    notices and get a surfaced notice when outside base
    (`tls_transport.rs:164-168`, `outbounds.rs:3542-3549`).
  - Single open + fd-based validation: `O_NONBLOCK` (FIFO cannot hang),
    regular-file and 1 MiB cap on the opened fd, bounded read, UTF-8 check
    (`tls_transport.rs:170-248`). Metadata/read TOCTOU is eliminated.
- Threat model and `-D` base semantics documented in README.md:66-76,
  111-119 and SPEC.md:773-780; matches prior review's alternative acceptance
  criterion ("explicitly change threat model in SPEC/README and add negative
  tests").
- Tests: `tests/v022_openvpn.rs:554-658` covers `../` escape, absolute
  outside (+notice), absolute inside (no notice), missing (single diagnostic,
  no duplicate missing-ca), oversized, invalid UTF-8, symlink out/in, FIFO.
  CLI tests exercise `-D`.
- Probe: absolute `ca_path` outside `-D` yields rc=0 with the outside-base
  notice in both `warnings` and `notices`.
- Residual: P3-N1 (canonicalize→open swap window) and P3-N2 (TLS absolute
  paths have no notice).

### P1-R3 — Single-CA pinning + hostname-binding disclosure — **FIXED**

- `crates/singbox-config/src/outbounds.rs:3851-3868`: `ca`/`ca_path` must
  contain exactly one `-----BEGIN CERTIFICATE-----`/`-----END CERTIFICATE-----`
  block; zero or multi-root rejected with `invalid_value` at the source field
  (`ca` or `ca_path`). Verified engine accepts only the `CERTIFICATE` label
  (rustls-pki-types 1.15.1 `SectionKind::try_from`: only `b" CERTIFICATE"`;
  unknown labels ignored; one PEM block = one DER cert), so the count matches
  the engine's trust anchors.
- Every OpenVPN outbound emits the CA-only / no-hostname-binding /
  no-revocation-on-any-chain notice (`outbounds.rs:3866-3868`).
- README.md:111-115 now discloses that all-v3 chains also ignore hostname
  mismatch (matches engine `proxy/src/openvpn/tls.rs:46-60`
  `NotValidForName`→Ok mapping), and single-CA is enforced, not just advised.
  SPEC.md:741, 781-782 aligned.
- Tests: `tests/v022_openvpn.rs:517-551` (inline multi-CA, `ca_path` multi-CA
  at exact path, zero-block CA, CA-only notice).

---

## Prior P2 disposition

### P2-R4 — `route.final` omitted + DIRECT first beside openvpn — **FIXED**

- `crates/singbox-config/src/route.rs:217-227` pushes notice when default
  MATCH resolves to the first outbound; helper
  `route.rs:233-248` requires first outbound kind `direct` and at least one
  `openvpn` outbound.
- `crates/singbox-config/src/lib.rs:183-190` emits the same notice when the
  whole `route` section is absent.
- Tests: `tests/v022_openvpn.rs:660-710` (route `{}`, no route section,
  explicit final=openvpn none, openvpn first none).
- Probe: warnings contain `$.route.final: route.final is omitted, so traffic
  defaults to the first outbound "direct" (direct) and bypasses the openvpn
  outbound`.
- Residual: P3-N5 (explicit `route.final: direct` is silent, by design).

### P2-R5 — Runtime fake-server / no-leak / pushed-option tests — **FIXED via acceptance fixture + UNVERIFIED disclosure**

- Real OpenVPN 2.6.19 acceptance fixture (`reports-v022/acceptance/`):
  `run2-v3.txt` (TCP tunnel HTTP + remote DNS `tunnel.test` + in-tunnel UDP
  packet, peer 10.8.0.2), `run2-v1.txt` (v1 CA/server/client full E2E,
  10.9.0.2), `run2-userpass.txt` (no client cert, auth script saw
  `user=[alice]`), `run2-wrongca.txt` (UnknownIssuer, both tunnel and
  leak-listener dials fail, only `/direct-control` positive control hit),
  `run2-down.txt` (Connection refused, both fail, no leak). Logs show
  `curl_exit=0` for in-tunnel path, `curl_exit=52/56` for fail-closed, and
  `match Match using ovpn` routing.
- Sandbox limits in REPORT.md:72-95 (seccomp UDP EPERM, TUNSETIFF absent,
  no non-lo ingress delivery) are consistent with the logs (e.g. SOCKS UDP
  return timeout) and with the pre-existing README UNVERIFIED #2.
- Remaining runtime modes named precisely in README.md:137-148 (UNVERIFIED
  #7: proto udp, SOCKS UDP reply, tls-crypt/v2, CBC, comp_lzo, IPv6 tunnel,
  pushed redirect-gateway/block-ipv6/auth-token, vpngate, rekey soak) and
  SPEC.md:791-796. README correctly states pushed options are parsed/logged
  but not applied to the host and client-configured `dns` is authoritative.
- Residual: P3-N7 (acceptance ran on a pre-rework binary and fixture
  `mkconfig.py` hard-codes `proto: "udp"` vs REPORT's `proto tcp`; REPORT's
  "pushed DNS/route proven" wording is broader than what was isolated).

### P2-R6 — Legacy auth / compression gating — **FIXED**

- `outbounds.rs:3802-3808`: `auth: MD5` (case/trim normalized) rejected with
  `unsupported_value`, no opt-in.
- `outbounds.rs:3824-3829`: `auth: SHA1` accepted with legacy notice;
  `SHA256` default emitted explicitly.
- `outbounds.rs:3830-3841`: `comp_lzo` + any CBC in `data_ciphers` is
  `conflict`; `comp_lzo` + AEAD emits notice.
- Tests: `tests/v022_openvpn.rs:712-736` (MD5 error, SHA1 notice,
  comp_lzo+AEAD notice; comp_lzo+CBC conflict in cipher test at :367-375).
  Notices now visible via P1-R1.

### P2-R7 — DNS bare IPv6 / duplicates — **FIXED**

- `outbounds.rs:3603-3629`: `parse_openvpn_dns_entry` uses
  `SocketAddr` parse then bracket-strip + `IpAddr` parse, accepting bare IPv6
  and bracketed IPv6 with/without port, `IP:port`, `udp://`, `tcp://`;
  rejects other schemes, hostnames, port 0, and path/query characters.
- `outbounds.rs:4067-4093`: max 8, duplicate normalization
  (`1.1.1.1` vs `udp://1.1.1.1:53` same key `(udp, ip, 53)`), duplicate error
  at `dns[i]`.
- Tests: `tests/v022_openvpn.rs:738-771`.
- Residual: P3-N3 (scheme is part of duplicate key; IPv4-mapped forms not
  normalized).

### P2-R8 — Explicit empty `data_ciphers` — **FIXED**

- `outbounds.rs:3702-3728`: tracks whether field was supplied and whether any
  non-empty cipher name was produced; explicit `[]`, `[""]`, `[":"]`, `""`
  rejected with `invalid_value` at `data_ciphers`; invalid entries reported at
  `$.outbounds[i].data_ciphers[j]` (`outbounds.rs:3709-3713`).
- Tests: `tests/v022_openvpn.rs:773-801`.
- Residual: P3-N4 (leading/trailing/duplicate colon components accepted as
  long as one valid name exists; probe `[":::AES-256-GCM::"]` rc=0).

### P2-R9 — `server` grammar + credential bounds — **FIXED**

- `outbounds.rs:3559-3598`: `validate_openvpn_server` accepts IP literal
  (bracketed IPv6 normalized) or RFC 1123 hostname (label 1..63, alnum/hyphen,
  no leading/trailing hyphen, ≤253, trailing dot allowed, all-numeric dotted
  forms refused as invalid IPv4); punctuation/underscore/`@`/`?` rejected.
  Called at `outbounds.rs:3667-3680` after trim.
- `outbounds.rs:3983-4004`: username/password reject CR/LF/NUL and >256 bytes.
- Tests: `tests/v022_openvpn.rs:803-852`.
- Residual: P3-N6 (single all-numeric label like `123` rejected as hostname;
  over-strict, not a bypass).

### P2-R10 — Regression matrix + CLI tests — **FIXED**

- `tests/v022_openvpn.rs` now has 25 tests; new ones cover path confinement
  matrix, single-CA, route notice, MD5/comp_lzo, DNS IPv6/dups, empty
  `data_ciphers`, server/credential bounds, tls/insecure/skip_cert_verify
  unknown-field aliases, peer_info IV_VER, tls_crypt_v2 structure + `_path`
  source path, expanded sentinel secrets (username, certificate, key,
  tls_crypt, tls_crypt_v2, password, peer_info), example check.
- `bins/sing-box/tests/cli_tests.rs:663-775` covers CLI `check` text/JSON
  notices, secret non-echo, and `run` startup notices.
- Residual: P3-N8 (TLS `certificate_path` relative-escape row not directly
  tested; CLI secret coverage is password-in-check only; run test has no
  sentinel; no device-file row beyond FIFO).

---

## Prior P3 disposition (all FIXED)

- **P3-R11** — SPEC.md:748 `mtu` now `u32 1280..=65495` with engine default
  1500; README.md:88 same; implementation `outbounds.rs:4034-4043` matches.
- **P3-R12** — README.md:66-70 and SPEC.md:741, 773-775 document relative
  `_path` base as `-D` working directory (default cwd), not config directory.
- **P3-R13** — `parse_pem_or_path` returns source field
  (`outbounds.rs:3514-3554`); failed `ca_path` returns `Some(ca_path)` so
  `outbounds.rs:3843-3850` does not emit duplicate missing-`ca`;
  `tls_crypt_v2_path` errors at `tls_crypt_v2_path`
  (`outbounds.rs:3970-3972`, `tls_crypt_v2_source`); engine dry-run failures
  still generic non-secret at `$.outbounds[i]` (`lib.rs:513-520`) by design.
  Tests `v022_openvpn.rs:601-613, 906-916`.
- **P3-R14** — `outbounds.rs:3953-3976` validates exactly one BEGIN/END
  labelled block, base64 body decodes >256 bytes; tests
  `v022_openvpn.rs:874-904` (BEGIN-only, bad base64, short body, 300-byte ok).
- **P3-R15** — `IV_VER` added to reserved peer_info keys
  (`outbounds.rs:4104-4107`); array join documented README.md:91-92,
  SPEC.md:750; `bbr3` intentional non-exposure documented README.md:92-93,
  SPEC.md:751. Test `v022_openvpn.rs:865-871`.
- **P3-R16** — `format` secret preservation documented SPEC.md:789-790;
  `examples/openvpn.json` automated check test
  `v022_openvpn.rs:972-979` (and CLI tests use the example); README
  UNVERIFIED #7 names pushed-option and tunnel-down scope
  (README.md:137-148).

---

## Regression / bypass audit of the rework

Checked and found no new P0/P1/P2:

- Engine-visible mappings unchanged: default AEAD `cipher`/`data-ciphers`
  emission, CBC-only-explicit policy, fallback policy (`outbounds.rs:3741-3794,
  4158-4166`), auth emission, comp-lzo string form, wrap fields, dialer
  parsing, unknown-field rejection via `cur.finish` (`outbounds.rs:4143-4144`).
- Single-CA check aligned with engine PEM parser label handling (see P1-R3);
  extra non-`CERTIFICATE` PEM labels are ignored by the engine as well
  (probe: one CERT + one `X509 CERTIFICATE` block accepted, engine only
  trusts the `CERTIFICATE` one).
- Notices carry no secrets and do not alter exit codes; JSON schema adds
  `warnings`/`notices` without changing `ok`/`errors`; error object preserves
  empty arrays. Sentinel tests cover library diagnostics and notices plus CLI
  stdout/stderr/JSON.
- Path helper change applies uniformly to TLS and OpenVPN callers; valid
  in-base relative tests (`v021_xhttp`, `v02_matrix`) still pass per supplied
  results.
- `check`/`run` base_dir remains absolute (`main.rs:64`, `runner.rs:100-107`),
  consistent with helper canonicalization.

---

## Residual P3 findings (non-blocking)

### P3-N1 — `read_pem_file` canonicalize→open swap window remains
`tls_transport.rs:142-180` canonicalizes then opens the resolved path without
`O_NOFOLLOW`/`fstat`-verified path confinement. Metadata→read TOCTOU is closed
(fd is used), but an attacker who can mutate files inside `-D` between
`canonicalize` and `open` could swap a relative file to a symlink outside `-D`
and bypass the outside-base notice. Impact is low: the same attacker/config
could already specify an absolute path (allowed with notice); fixed by opening
with `O_NOFOLLOW` and/or verifying `/proc/self/fd` or `openat` chain if desired.

### P3-N2 — TLS `certificate_path` absolute outside `-D` has no notice
`tls_transport.rs:117` passes `None` for notices for TLS callers; relative
confinement applies, but absolute paths outside `-D` are accepted silently
(unlike OpenVPN `*_path` which gets a notice, `outbounds.rs:3542-3549`). README
contextualizes the notice under OpenVPN; consider surfacing for TLS too or
stating explicitly that only OpenVPN fields notice.

### P3-N3 — DNS duplicate key includes scheme / no IPv4-mapped normalization
`outbounds.rs:3603-3629, 4074-4093`: `1.1.1.1` and `tcp://1.1.1.1` are
distinct keys (same server, different transport), and
`::ffff:1.1.1.1` vs `1.1.1.1` are distinct. Matches prior requirement for the
tested normalized duplicate; minor hardening only.

### P3-N4 — `data_ciphers` tolerates empty colon components
`outbounds.rs:3706-3719` splits on `:` and filters empty names; explicit
field with at least one valid name plus stray separators
(`[":::AES-256-GCM::"]`) is accepted (probe rc=0). Prior P2-R8 required
rejecting explicitly empty arrays, which is fixed; rejecting stray separators
would be stricter.

### P3-N5 — Explicit `route.final: direct` beside openvpn is silent
`route.rs:195-227` only notifies on omitted/empty final resolving to the
direct first outbound. Explicit `"final": "direct"` or a rule that routes to
direct emits no notice. Arguably intentional (explicit user choice); prior
P2-R4 was specifically the omitted-default hazard.

### P3-N6 — `server` single all-numeric label rejected
`outbounds.rs:3580-3594`: `labels.iter().all(all digits)` rejects `"123"` as
well as invalid IPv4 `999.1.1.1`, though RFC 1123 permits an all-numeric
label. Over-strict rejection, not a bypass.

### P3-N7 — Acceptance evidence predates rework binary; fixture `proto` mismatch
- REPORT.md:62-64 states acceptance used a pre-existing binary sha256
  `3f98bce0…` "Not rebuilt"; acceptance logs are timestamped 18:37-18:39 and
  current `target/debug/sing-box` is sha256 `73a3adc3…` (rebuilt 18:51). The
  rework changes are frontend-only and their behavior is covered by the
  25+2 tests, but E2E was not re-run against the final build.
- `reports-v022/acceptance/mkconfig.py:4` hard-codes `"proto":"udp"`, while
  REPORT.md:82-84 says all E2E was `proto tcp` (server `proto tcp-server`) and
  the logs are consistent with TCP; the exact TCP configs/server configs and
  the `sed`/override that produced them are not saved, so the fixture is not
  literally reproducible from the saved scripts.
- REPORT.md:221-223 "pushed DNS/route + tunnel-down/wrong-CA no-leak proven"
  is broader than what is isolated: README.md:141-147 correctly notes pushed
  options (redirect-gateway/block-ipv6/auth-token and pushed DNS/route
  application) are not applied to the host and client-configured `dns` is
  authoritative; acceptance only demonstrates remote DNS with client-configured
  DNS matching the pushed value.
- REPORT headers say 2026-12-20 while file/log timestamps and current UTC date
  are 2026-12-19 (timezone/documentation nit).

### P3-N8 — Minor test-matrix gaps
`tests/v022_openvpn.rs` does not directly test TLS `certificate_path`
relative-escape rejection (shared helper covers it; existing v02/v021 cert_rel
tests only exercise valid paths), CLI secret-non-echo covers only `password` in
`check` (expanded secrets are library-level), `cli_run_openvpn_notices_at_startup`
does not include a sentinel, and device-file rejection is only covered via FIFO.

### P3-N9 — CA content validation stops at block count
`outbounds.rs:3855-3865` validates PEM block count only; malformed base64/DER
inside the single CERTIFICATE block is caught by the engine dry-run generic
diagnostic at `$.outbounds[i]` (`lib.rs:513-520`). Non-secret and explicitly
accepted by design (P3-R13), noted for completeness.
