# psiphon-rust 合并结果（RESULT）

## 产物
- 统一单 crate：`/home/hatch/workspace/psiphon-rust/psiphon-rust/`
  - `src/server_entry.rs`（源自 `hermes-scaffold/`）
  - `src/config.rs`（源自 `hermes-scaffold/`）
  - `src/instance.rs`（源自 `hermes-scaffold/`，重写生命周期/抽象流）
  - `src/ossh.rs`（源自 `agy-ossh/src/obfuscator.rs`，保留 GPL-3.0-or-later 文件头）
  - `src/russh_adapter.rs`（源自 `agy-russh/src/russh_adapter.rs`，保留文件头）
  - `LICENSE`（GPL-3.0 全文，源自 `hermes-scaffold/LICENSE`）
- 原三目录 `hermes-scaffold/`、`agy-ossh/`、`agy-russh/` 未改动。

## 原始测试结果
命令：`cd psiphon-rust && cargo test`（cargo 1.100.1 / rustc 1.100.1）

```
test result: ok. 58 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

按模块分布（从 `cargo test` 原始输出统计）：
- `config`: 9 passed
- `instance`: 14 passed
- `ossh`: 14 passed
- `russh_adapter`: 7 passed
- `server_entry`: 14 passed

Doc-tests: 0 passed; 0 failed。

## 新增/关键测试
- `instance::tests::drop_releases_instance_and_stops_reconnect_task`：验证 drop 释放 `Instance` 且 reconnect task 停止拨号。
- `instance::tests::concurrent_start_and_stop_are_race_safe`：20 轮并发 start_reconnect/stop 竞态。
- `instance::tests::dial_tcp_stop_during_dial_does_not_return_ok`：stop 后拨号返回 `BrokenPipe`，不返回 `Ok`。
- `instance::tests::dial_tcp_applies_timeout`、`dial_tcp_concurrent_calls_are_serialized`：超时与 dial 串行化。
- `instance::tests::two_instances_independent_one_stopped_one_alive`：双实例不同 tag/region/entry，一停一活互不影响。
- `russh_adapter::tests::ossh_stream_russh_connect_and_direct_tcpip_echo`：真实跨模块集成，`ObfuscatedSshStream` 客户端/服务端经 duplex 跑通 OSSH preamble + NEWKEYS 切换 + russh `connect_stream` + 密码认证 + `direct-tcpip` echo。
- `server_entry::tests::validate_ossh_requires_credentials_hostkey_and_capabilities`：P0-3 覆盖。
- `server_entry::tests::debug_redacts_secrets`、`russh_adapter::tests::password_payload_debug_redacts_password`：Debug 脱敏。

## 依赖后端
- `Cargo.toml:12`：`russh = { version = "0.66.2", default-features = false, features = ["ring", ...] }`
- `Cargo.lock` 无 `aws-lc-rs` / `aws-lc-sys`；包含 `ring`（`Cargo.lock:1191`，且 `russh` 依赖列表含 `"ring"` 于 `Cargo.lock:1273`）。
- `cargo test` 在 ring 后端下 58/58 通过。

## 未做/边界
- 未启动真实 psiphond 联调（无 Go 侧产出）。
- `Instance::dial_tcp` 目前仍只做注入式传输拨号；OSSH/russh 握手已实现且集成测试通过，但尚未串入 `Instance` 完整会话状态机。
- 未新增 Go golden vectors；协议参数均沿用 SPIKE_PROTOCOL.md 既有事实，未编造。
