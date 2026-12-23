# SELF_REVIEW

## P0 逐项证据（文件:行）

### P0-1 TcpDialer 抽象 BoxStream，不锁死 TcpStream
- `src/instance.rs:51`：`pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}`
- `src/instance.rs:53`：blanket impl `impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}`
- `src/instance.rs:57`：`pub type BoxStream = Box<dyn AsyncStream>;`
- `src/instance.rs:66`：`pub type TcpDialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;`
- `src/instance.rs:70-76`：`TcpDialer::dial_tcp` 返回 `TcpDialFuture<'a>`
- `src/instance.rs:344`：`Instance::dial_tcp(&self, dialer: &dyn TcpDialer) -> io::Result<BoxStream>`
- 测试 `src/instance.rs:517`：注入 dialer 经 `BoxStream` 完成 ping/pong；`src/instance.rs:538` 起超时/stop/串行化测试。

### P0-2 reconnect Arc 循环泄漏：Weak + Drop/stop 原子化 + 并发竞态 + drop 测试
- `src/instance.rs:114-126`：`Inner` 持有 state/task/dial_gate；`Instance` 只持有 `Arc<Inner>`（无任务反向强持 `Arc<Instance>`）。
- `src/instance.rs:253-257`：`impl Drop for Instance { fn drop(&mut self) { self.inner.stop(); } }`
- `src/instance.rs:164-176`：`Inner::stop()` 在同一 task 锁内 `stopped = true`、generation 递增、取走并 abort 旧 handle，再置终态 `Stopped`。
- `src/instance.rs:358-416`：`start_reconnect` 全程持 task 锁检查 stopped/abort 旧任务/递增 generation/spawn/写回 handle；后台任务只持 `Weak<Inner>`（`src/instance.rs:371`），每轮先 `weak.upgrade()` 并校验 generation（`src/instance.rs:384`），退出不覆盖 `Stopped`。
- `src/instance.rs:147-162`：状态写入用单一 Mutex 串行化，`Stopped` 不可逆；generation 不匹配的旧任务状态更新被丢弃。
- 测试 `src/instance.rs:806`：`drop_releases_instance_and_stops_reconnect_task`（drop 后 Weak upgrade 为 None 且拨号计数不再增长）。
- 并发测试 `src/instance.rs:848`：`concurrent_start_and_stop_are_race_safe`。

### P0-3 validate_ossh 补凭据/公钥/能力
- `src/server_entry.rs:326-357`：`validate_ossh()` 依次校验 port、sshObfuscatedKey、sshUsername（`:332-336`）、sshPassword（`:337-341`）、sshHostKey 存在（`:342-345`）、base64 可解码且非空（`:346-350`）、capabilities 含 `OSSH`（`:351-353`）与 `ssh-api-requests`（`:354-356`）。
- 错误类型 `src/server_entry.rs:51-60`：`MissingSshUsername` / `MissingSshPassword` / `MissingSshHostKey` / `InvalidSshHostKey` / `MissingCapability`。
- 测试 `src/server_entry.rs:553`：逐项缺失/非法 base64/缺能力均返回对应错误；SAMPLE_HEX 条目 `src/server_entry.rs:392-410` 通过。

## P1 顺修证据
- dial 单飞/停止后不返回 Ok/超时：
  - `src/instance.rs:125` `dial_gate`；`:198` `let _gate = self.dial_gate.lock().await;`
  - `src/instance.rs:208` `tokio::time::timeout(self.dial_timeout, dial_future)`
  - `src/instance.rs:218-228` 完成拨号后复查 active generation，已停止则 drop stream 返回 `BrokenPipe`
  - `src/instance.rs:105` 默认 10s 本地超时；`:279` `with_policy_and_timeout` 可覆盖
- `HandshakeParams` 补 `dial_duration` / `candidate_number` / `padding` / `pad_response`：`src/russh_adapter.rs:115-133`；wire 断言 `src/russh_adapter.rs:1123-1127`。
- `config` 补 `propagation_channel_id` / `sponsor_id`：`src/config.rs:83-84,100-102,149-175`；测试 `src/config.rs:284-303`。
- Debug 脱敏：
  - `src/server_entry.rs:135-158`（`ServerEntry` 自定义 Debug，隐藏 webServerSecret/sshPassword/sshObfuscatedKey/raw fields）
  - `src/server_entry.rs:76-87`（`LegacyPrefix` 隐藏 secret/cert）
  - `src/russh_adapter.rs:101-109`（`SshPasswordPayload` 隐藏 ssh_password）
  - 测试 `src/server_entry.rs:595`、`src/russh_adapter.rs:845`
- russh 去 aws-lc 选 ring：`Cargo.toml:12-29` `default-features = false` + `ring`；`Cargo.lock` 无 `aws-lc-*`，`ring` 在 `Cargo.lock:1191`，`russh` 依赖 `ring` 于 `Cargo.lock:1273`；`cargo test` 58/58 通过。

## 集成测试
- OSSH+russh 跨模块：`src/russh_adapter.rs:855` `ossh_stream_russh_connect_and_direct_tcpip_echo`，使用 `crate::ossh::{ObfuscatedSshStream, ClientConfig, ServerConfig}` 包裹 `tokio::io::duplex`，服务端 `accept_server` + `russh::server::run_stream`，客户端 `ObfuscatedSshStream::new_client` 传入 `PsiphonSshSession::connect_over_stream`，执行密码认证与 `direct-tcpip` echo。
- 双实例独立：`src/instance.rs:671` `instances_are_independent`、`src/instance.rs:685` `two_instances_independent_one_stopped_one_alive`（不同 tag/region/entry，一停一活）。

## 自审结论
- 所有要求项均有实现与测试证据；`cargo test` 原始计数 58 passed / 0 failed。
- 未修改原三目录；`src/ossh.rs` 保留原 GPL-3.0-or-later 文件头（`:1-25`），根目录保留完整 `LICENSE`。
- 未编造协议参数：新增 handshake 字段仅按 SPIKE_PROTOCOL §3.4 既有字段名（`dial_duration`/`candidate_number`/`padding`/`pad_response`），config 身份字段仅按 §3.4/§5.1 既有名称，均未硬编码默认协议值。
- 已知边界：`Instance` 尚未把 `dial_tcp` 返回流串入 OSSH/russh 握手（已在 RESULT.md 说明）。
