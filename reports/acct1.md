# `acct1` Spec Author Report — `singbox-rust` v0.1 MVP

- **Role**: Spec Author (`acct1`)
- **Date**: 2026-12-17
- **Deliverable**: [`SPEC.md`](../SPEC.md)
- **Code written**: None (spec-only phase, per instructions)

---

## 1. Empirical Audit of Concord Engine (`~/workspace/concord-openclash/src/concord`)

Before authoring `SPEC.md`, I inspected Concord's source tree (`commit 62ba5f9` + local v5 working tree) to ground every schema translation and error-policy decision in real engine capabilities:

1. **VLESS Encryption (ML-KEM-768 + X25519) — PRESENT**:
   - Verified in `crates/proxy/src/vless/encryption/{mod.rs,handshake.rs,server.rs}` and `Cargo.toml:156` (`ml-kem = "0.3"`).
   - Supports Xray's `mlkem768x25519plus.{native|xorpub|random}.{0rtt|1rtt}[.<padding>].<pubkeys...>` grammar via `encryption::Client::parse(&opts.encryption)`.
   - Spec wires `$.outbounds[*].encryption` directly into `VlessOpts.encryption` and enforces hard validation at `check` time (zero silent downgrade).
2. **VLESS Vision (`xtls-rprx-vision`) — PRESENT**:
   - Verified in `crates/proxy/src/vless/mod.rs:177-187` and `crates/proxy/src/vless/stream.rs`.
   - Requires TLS or VLESS `encryption` and plain TCP transport (`crates/proxy/src/vless/mod.rs:68-76`); `SPEC.md` enforces upfront conflict checks against non-TCP transports and `multiplex`.
3. **REALITY & Post-Quantum REALITY — PRESENT**:
   - Verified in `crates/config/src/proxy/parse/tls.rs:25-48` (`public-key` 32-byte raw URL-safe base64, `short-id` even hex `<= 16`, `support-x25519mlkem768`).
4. **XHTTP (SplitHTTP) — PRESENT**:
   - Verified in `crates/transport/src/xhttp/config.rs:19-228` and `crates/config/src/proxy/parse/transport.rs:56-150`.
   - Supports `auto`, `stream-one`, `stream-up`, `packet-up`, padding/placement/session/seq options, `xmux` (`reuse-settings`), and `downloadSettings` (`download-settings` uplink/downlink separation).
5. **uTLS Fingerprints — PRESENT (with BoringSSL fidelity note)**:
   - Verified in `crates/tls/src/fingerprints.rs:13-149` (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `random`, `chrome120`, `firefox120`, `safari16`).
   - Exact ClientHello on REALITY; BoringSSL approximates non-Chrome fingerprints to `chrome`/`chrome120` on non-REALITY TLS (`fingerprints.rs:97-129`). Documented transparently in `SPEC.md` §6.5.
6. **Multiplex (`sing-mux`) — PRESENT**:
   - Verified in `crates/proxy/src/smux.rs` and `crates/transport/src/singmux/` (`smux`, `yamux`, `h2mux`, `padding`, `brutal_exchange`).
7. **Inbounds, TUN, DNS, Rules, Clash API — VERIFIED GAPS HANDLED EXPLICITLY**:
   - **Inbounds**: `listeners` (`crates/config/src/listener/parse.rs:38-61`) natively supports multiple `socks`, `http`, `mixed`, `tproxy`, and `redir` listeners; `tun` is top-level single-instance only (`>1` TUN rejected as `conflict`), and `auto_redirect: true` / `endpoint_independent_nat: true` are explicitly rejected (`engine_unsupported`).
   - **DNS**: Supports `udp`, `tcp`, `tls`, `https`, `quic`, `system`, `rcode`, per-upstream `#h3=true` (`crates/dns/src/build.rs`), `#<detour>`, FakeIP (`fake-ip-filter-mode: rule`), and `nameserver-policy` (domain/suffix/rule-set; `domain_keyword` in non-FakeIP DNS rules explicitly rejected).
   - **Route `protocol` & `rule_set`**: Concord `Cond` (`crates/config/src/rule.rs:43-98`) has no generic sniffed-protocol rule matcher and `RuleFormat` (`crates/config/src/provider.rs:142-148`) has no `.srs` binary parser. `SPEC.md` handles `protocol: "dns"` cleanly via `DST-PORT,53` + `tun.dns-hijack`, supports `inline` and `local` JSON `source` rule sets, and explicitly rejects non-`dns` `protocol` values and binary `.srs` / `remote` rule sets with exact JSONPath errors.
   - **Zero-Quarantine Gate**: Because Concord's Clash loader quarantines unsupported proxies with warnings, `SPEC.md` requires `singbox-rust` to promote any `Profile::quarantined` entry or security/capability warning to a hard error (`engine_unsupported`).

---

## 2. Host Toolchain Baseline Audit (For `acct2`)

- Local `~/.rustup/toolchains/` contains:
  - `1.100.0-x86_64-unknown-linux-gnu` (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`)
  - `stable-x86_64-unknown-linux-gnu` (`x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`)
- Local C/C++ cross-compilers:
  - Host `/usr/bin/gcc` (for `x86_64-unknown-linux-gnu`)
  - `~/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross` (for `aarch64-unknown-linux-musl`)
  - **Missing on host (acct2 to provision)**: `x86_64-linux-musl-cross` (for static `amd64-musl`) and `aarch64-linux-gnu-{gcc,g++}` (for dynamic `arm64-glibc`).

---

## 3. Handoff Notes for `acct2` (Builder) & `acct3` (Verifier)

- **Do not modify `~/workspace/concord-openclash/src/concord`**: depend on it read-only via relative path deps and mirror its `[patch.crates-io]` section in `~/workspace/singbox-rust/Cargo.toml`.
- **Check `dns.disable_cache`**: verify whether Concord `dns.cache-max-size: 0` disables cache or selects default; if it selects default, fail with `unsupported_field` at `$.dns.disable_cache` rather than silently caching (`SPEC.md` §5.3).
- **Acceptance tests `T1`–`T7`** in `SPEC.md` §8 define all required host tests and explicitly list `UNVERIFIED` scope (live external proxy servers, physical router TUN/TProxy/Redirect, native ARM64 hardware execution, and 24–72h memory soak).
