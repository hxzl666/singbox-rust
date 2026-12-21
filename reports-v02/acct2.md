# `singbox-rust` v0.2.0 Builder Audit Summary (`acct2`, Gemini)

See full crash-safe build log and verbatim evidence in `reports-v02/REPORT.md`.

## Concord Read-Only Compliance (`~/workspace/concord-openclash/src/concord`)

- **`acct2` edits to Concord**: **0 files modified** (strict read-only consumption).
- **Concord `HEAD` (before & after)**: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`
- **Pre-implementation `git diff | sha256sum`** (Checkpoint 0):
  ```text
  32d1b54b50c79da343d95f9204e421f199afa8b123e4f0ad52fdac2e8aebc2c4  -
  ```
- **Post-packaging `git diff | sha256sum`**:
  ```text
  d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56  -
  ```
- **Explanation of external diff delta**: File mtime inspection shows an unrelated external concurrent task in `~/workspace/concord-openclash/src/concord` modified desktop/controller logging/test files between `13:03` and `13:32` UTC (`crates/api/src/logging.rs`, `crates/controller/src/{http.rs,routes.rs}`, `crates/controller/tests/routes.rs`, `bins/desktop/src/standalone.rs`, `bins/desktop/tests/{cli_compat.rs,standalone.rs,log_allocation.rs}`). Zero modifications were performed by `acct2`.
- **Post-packaging `git -C ~/workspace/concord-openclash/src/concord status --short`**:
  ```text
   M Cargo.lock
   M bins/desktop/Cargo.toml
   M bins/desktop/src/check.rs
   M bins/desktop/src/main.rs
   M bins/desktop/src/standalone.rs
   M bins/desktop/tests/group_config.rs
   M bins/desktop/tests/standalone.rs
   M crates/api/src/bus.rs
   M crates/api/src/control.rs
   M crates/api/src/control/config.rs
   M crates/api/src/control/tests.rs
   M crates/api/src/convert.rs
   M crates/api/src/lib.rs
   M crates/api/src/logging.rs
   M crates/common/src/conn.rs
   M crates/config/src/general.rs
   M crates/config/src/keys.rs
   M crates/config/src/proxy/parse.rs
   M crates/config/src/raw.rs
   M crates/config/src/report/cause.rs
   M crates/config/src/tun.rs
   M crates/config/tests/report_causes.rs
   M crates/config/tests/report_levels.rs
   M crates/config/tests/tiers.rs
   M crates/controller/src/http.rs
   M crates/controller/src/lib.rs
   M crates/controller/src/routes.rs
   M crates/controller/src/shapes.rs
   M crates/controller/tests/routes.rs
   M crates/engine/Cargo.toml
   M crates/engine/src/apply/profile.rs
   M crates/engine/src/engine.rs
   M crates/engine/src/engine/lifecycle_tests.rs
   M crates/engine/src/engine/tests.rs
   M crates/engine/src/oom/tests.rs
   M crates/engine/src/ops.rs
   M crates/engine/src/resources/rule_providers.rs
   M crates/engine/src/usage.rs
   M crates/group/src/provider/mod.rs
   M crates/inbound/src/tproxy_udp.rs
   M crates/inbound/src/transparent.rs
   M crates/platform/src/home/bounded.rs
   M crates/platform/src/home/mod.rs
   M crates/platform/src/home/plain.rs
   M crates/platform/src/home/subdir.rs
   M crates/platform/src/lib.rs
   M crates/platform/src/tproxy_udp.rs
   M crates/proto/src/types/live.rs
   M crates/proxy/src/ctx.rs
   M crates/proxy/src/server/certs.rs
   M crates/tunnel/src/flow.rs
   M crates/tunnel/src/table.rs
  ?? bins/desktop/src/cli.rs
  ?? bins/desktop/tests/cli_compat.rs
  ?? bins/desktop/tests/log_allocation.rs
  ?? crates/controller/src/ui.rs
  ```

## Release Deliverables Verified (Post `P1-1`/`P2-1`/`P3-1` Rebuild)

- All 4 release binaries rebuilt cleanly from a single identical Concord snapshot (`HEAD`: `62ba5f98e7de41dc517dc0166fa4b15f241a26c4`, `git diff | sha256sum` before & after: `d575ca0b7e5762753083bc0c12583421dd18f942e81f6493b6cfd0ecee3a3c56`).
- `package/sing-box-v0.2.0-linux-amd64-glibc` (`6ee40078fdefca422e4ab57b5a2126e6dcfdfcc954caa343fff0809359d6f8e6`)
- `package/sing-box-v0.2.0-linux-amd64-musl` (`d5540fef6cd0a203f06a959c133a1c4c52c5a14b397ba549e32d81c468c7fc5a`)
- `package/sing-box-v0.2.0-linux-arm64-glibc` (`ed54eab5838ab161d16ac077cce28a07a18191dd6cf488eb72dce8d647c2d46e`)
- `package/sing-box-v0.2.0-linux-arm64-musl` (`a889e5da300324c9de06e6966619735f8a3eab6026a312cf4a356723c895baf7`)
- `package/SHA256SUMS` (4/4 OK)
- `package/singbox-rust-v0.2.0-linux-release.tar.gz` (`f1ec4e064e5e862f59b6b6f5a0d4a92f93ec8132aa7669107ba197ff3b306cf4`, `64,900,406` bytes, `.sha256` OK, extracted 4/4 `SHA256SUMS` OK, 7/7 `examples/*.json` check OK)
