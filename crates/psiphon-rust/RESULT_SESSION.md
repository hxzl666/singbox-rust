# RESULT_SESSION：Instance 会话接线 + OSSH 安全/协议补齐

许可证：GPL-3.0-or-later（本 crate 及派生自 `psiphon-tunnel-core@515c9365` 的协议事实/向量）。
未改动 `psiphond-loopback/src/`（上游只读）、原三 spike 目录（`hermes-scaffold/`、`agy-ossh/`、`agy-russh/`）。

## 1. 验收命令与原始计数

- `cd psiphon-rust && cargo test --offline`（cargo/rustc 1.100.1）
  - 原始尾行：`test result: ok. 77 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.88s`
  - Doc-tests：`0 passed; 0 failed`
  - 模块分布（从原始输出统计）：`config` 9、`golden_vectors` 6、`instance` 21、`ossh` 20、`russh_adapter` 7、`server_entry` 14（合计 77）。
- `cd psiphon-rust && cargo build --offline --examples`：通过（exit 0）。
- Clippy：默认 stable 未安装 clippy component，使用已安装的 1.100.0：
  `rustup run 1.100.0 cargo clippy --offline --all-targets` → **0 warnings / exit 0**（含 lib、tests、example）。

## 2. 任务逐项证据

### 2.1 Instance 会话接线（核心）

- `InstanceState::Handshaking` 新增：`src/instance.rs:68-82`（`Handshaking` 在 `:75`）。
- `SessionError`（thiserror，分类 `InvalidConfig/Io/Ossh/Ssh/Handshake/Stopped/Timeout`；`is_permanent()` 识别配置/hostkey 永久错误）：`src/instance.rs:114-165`；不把 keyword/password/hostkey 原文放进错误文本，测试 `src/instance.rs:1595` 断言 Debug/Display 不含 hostkey/keyword/password 夹具。
- `InstanceSession`：`src/instance.rs:207-264`；公开方法 `handshake_response()` `:215`、`negotiated_algorithms()` `:220`、`is_closed()` `:225`、`open_direct_tcpip(host,port)->io::Result<BoxStream>` `:230`、`disconnect()` `:246`；`begin_disconnect`（stop 时同步置 closed + 有 runtime 则 spawn SSH disconnect）`:255`。
- 公开便捷入口：
  - `Instance::connect_session(&self, dialer: &dyn TcpDialer) -> Result<Arc<InstanceSession>, SessionError>`：`src/instance.rs:911`；
  - `Instance::open_direct_tcpip(&self, dialer, host, port) -> io::Result<BoxStream>`：`src/instance.rs:923`（有活会话复用，关闭时重建，不占用 connect 门开 channel）；
  - `lib.rs` 重新导出 `InstanceSession`/`SessionError`：`src/lib.rs:41-45`。
- 严格流程（`Inner::connect_session` / `connect_session_gated`：`src/instance.rs:540-699`）：
  - 预检 `validate_ossh` + `HostKeyPolicy::from_psiphon_base64` + 必填 propagation/sponsor（缺失/非法在拨号前 `InvalidConfig`，不编造默认值）：`precheck_session` `:414-474`；
  - `dial_transport` 计时（`Instant::now()`，`dial_duration_ms`）：`:579-581`；
  - `ObfuscatedSshStream::new_client`（每次 `ClientConfig::new(keyword)` 无固定 seed，新随机 seed）：`:590-593`、`src/ossh.rs:1552`；
  - `PsiphonSshSession::connect_over_stream`：username + JSON payload（随机 16B hex SessionId 每次新、`ClientCapabilities=["server-requests"]`、`SponsorId=config.sponsor_id`）：`:596-628`；
  - `psiphon-handshake`：propagation/sponsor 取 config；`client_version="1"`、`client_platform=std::env::consts::OS`、`client_features=[]`、`client_build_rev="515c9365"`、`network_type="WIFI"`、`relay_protocol="OSSH"`、实测 `dial_duration`、`candidate_number="1"`：`:640-655`；
  - `Connected` 仅在 handshake 成功 + 缓存在非停止状态下写入后置位：`:680-688`；失败外层回 `Idle`（`connect_session` `:540-560`），reconnect 中失败转 `Backoff`（`:1048-1058`），`Stopped` 终态由 `set_state` 保护（`:300-310`）。
- 单飞/共享会话：`connect_gate: tokio::sync::Mutex<()>` `:568`，缓存 live session 直接复用（`cached_live_session` `:348`，closed 过滤），`store_session` 持会话锁复查 active/generation `:364-376`，closed 后下次重建。
- `stop()` 即时取消：`await_with_stop` 用 `select!` 监听 `state_tx` 的 `Stopped` 与本地超时（`src/instance.rs:476-506`），dial 与 handshake 均走它；`stop()` 清缓存并 `begin_disconnect`：`Inner::stop` `:396-412`、`Instance::stop` `:1071`；`store_session` 检查停止竞态，绝不返回 Ok 会话。测试：`connect_session_stop_during_handshake_cancels_promptly` `:1623`、`dial_tcp_stop_during_dial_does_not_return_ok`（不再依赖 release 通知）`:1274` 附近。
- `reset_sessions()` / `link_changed()`：`src/instance.rs:954/965`（清会话回 `Idle`，不回退 `Stopped`；测试 `:1693`）。
- `start_reconnect` 改走完整 `connect_session`：`src/instance.rs:980-1067`；成功后持有 session 直到 `is_closed` 或 `Stopped`，再等 backoff 重连（成功后 `backoff = initial_backoff`）；永久错误停重试、回 `Idle`、记录 `last_error()`（`:869` 读取）。保留 `Weak<Inner>` + `Drop` + generation/abort 原子启停；既有 14 项 instance 测试语义保留并同步更新。新测试：`start_reconnect_stops_on_permanent_config_error` `:1667`、`start_reconnect_uses_full_connect_session_and_rebuilds_after_close` `:2261`。
- `dial_tcp` 语义统一：保留为传输层原语；成功置 `Connecting`（非 `Connected`），失败回 `Idle`，停止立即 `BrokenPipe`；文档 `:890-910`，原测试 `dial_tcp_dials_entry_endpoint_through_injected_dialer` 断言由 `Connected` 改为 `Connecting`（`src/instance.rs:1221` 附近），并在本文件说明。
- 集成测试：
  - 真实 russh server（OSSH accept_server + hostkey pin + JSON auth 校验）→ 到达 auth 后 handshake 被 russh 默认 global-request 拒绝：`instance_chain_reaches_auth_and_handshake_rejection_not_connected` `:1774`，断言错误为 `SessionError::Handshake`、状态非 `Connected`（回 `Idle`）、未缓存会话、第二次调用重新拨号（dial 计数≥2），并校验服务端收到 32 位小写 hex SessionId / `server-requests` / sponsor。
  - 自建能答 handshake 的 raw “none-KEX” mock（`#[cfg(test)] set_test_preferred_none` 仅测试开启，`src/instance.rs:1080`；生产走默认 russh 算法集）：`instance_connect_session_success_singleflight_and_direct_tcpip_echo` `:2107`，断言并发 `connect_session` 共享同一 `Arc`、dial 计数=1、状态 `Connected`、handshake 响应/协商算法回读、`Instance::open_direct_tcpip` 与 `InstanceSession::open_direct_tcpip` 均 echo、已活会话复用不打第二次拨号、disconnect 后下次重建（dial=2）、stop 清会话且 `is_closed()`。
- `examples/loopback_dual.rs` 改走 Instance API：`OutboundConfig` 含 propagation/sponsor 示例值（`:46-47` 常量、`make_config` `:153`）、`RealTcpDialer`（`:50`）、`connect_session`（`:80`）、`Instance::open_direct_tcpip`（`:118`）、双实例并发（`:287-318`）、`--kill-first` 在 A handshake 后 `stop()` A 再跑 B echo（`:229-285`）、保持 `RESULT=PASS` 格式且不打印密钥。仅 `cargo build --examples` 验证，真实 psiphond 运行待监工。

### 2.2 ossh Debug 脱敏

- `ClientConfig` 手写 Debug：`src/ossh.rs:1116-1138`（keyword/obfuscator_seed/padding_prng_seed 均 `<redacted>`/长度）。
- `ServerConfig` 手写 Debug：`src/ossh.rs:1179-1194`（keyword 脱敏，其余字段正常）。
- `ObfuscatedSshStream` 手写 Debug（移除 derive）：`src/ossh.rs:1517-1548`（keyword/padding_prng_seed/preamble 脱敏，cipher/PRNG 子 Debug 也已脱敏）。
- `ClientPrefixConfig`/`ServerPrefixSpec`：`src/ossh.rs:544-581`（只示 spec_name/len，不输出 prefix bytes hex）；`ClientPreamble`：`:588-600`（wire_bytes 脱敏）；`ParsedClientPreamble`：`:779-800`（obfuscator_seed/extracted_padding_seed 脱敏）；`PsiphonPrng` `:361-370` 与 `Rc4` `:179-186` 原已脱敏。
- 单测 `debug_redacts_keyword_seeds_and_wire_preamble`：`src/ossh.rs:3257`，断言各 Debug 串不含 keyword/seed hex/prefix bytes。

### 2.3 prefix `<24B` 补齐

- 实现：`pad_prefix_to_min_len` `src/ossh.rs:602-630`；`make_client_preamble_with_seed` / `make_client_preamble_with_seed_and_prefix_seed` `:641-722`；`make_server_preamble` / `make_server_preamble_with_seed` `:732-766`。不足 24B 时按上游 `ApplyPrefix` 用新鲜 ChaCha20 PRNG 补齐至 24B（补齐前先消耗一次 `Int63` 对齐 `regen.NewGenerator` 的 RNG 消耗，golden 4B 实测逐字节吻合），terminator 基于补齐后前 24B；`prefix_len` 返回补齐后长度（24）；空 prefix 明确视为无 prefix 并文档化（`:533-543`、`:725-731`）。公开 API 保持 OS CSPRNG，确定性路径由带 `prefix_padding_seed` 的函数提供。
- 单测：`short_prefix_is_padded_to_24_parseable_and_terminator_matches` `src/ossh.rs:3334`（8B 补齐、parse 回读 spec_name、C2S/S2C terminator 校验、空 prefix 行为）；golden 4B `src/golden_vectors.rs:324`。

### 2.4 SeedHistory

- `SeedHistoryConfig`/`SeedHistoryOutcome`/`SeedHistory`：`src/ossh.rs:1223-1395`；默认值 `HISTORY_SEED_TTL=24h`、`HISTORY_SEED_MAX_ENTRIES=1_000_000`、`HISTORY_CLIENT_IP_TTL=2min`、`HISTORY_CLIENT_IP_MAX_ENTRIES=10_000`（`:1209-1221`），零字段回落默认对齐上游 `NewSeedHistory`。
- 语义：`add_new` / `add_new_at(now, strict_mode, client_ip, seed)` `:1334-1375`；新 seed 接受；重复同 IP strict 拒/非 strict 接受；重复异 IP 拒；IP 记录过期/被淘汰未知拒；TTL 过期后同 seed 再接受；容量满按插入时间 FIFO 淘汰最旧（文档说明与上游 LRU 的差异：不因读/重复刷新 recency 或 TTL，`:1268-1290`）；内部 `Mutex`，`&self` 线程安全。
- `ServerConfig` 新增 `seed_history: Option<Arc<SeedHistory>>`、`strict_mode`（默认 true 对齐上游非 DisableStrict）、`client_ip`：`:1162-1176`（默认 `seed_history=None` 不改变既有行为）。
- `accept_server` 查重位置：magic 校验通过后、padding 长度校验前，普通与 prefixed 路径均调用 `check_seed_history`（`src/ossh.rs:1784-1791`、调用 `:1817` 与 `:1870`）；重复返回新 `ObfuscatorError::DuplicateSeed`（`:118`）。
- 单测：`seed_history_semantics_ttl_and_capacity` `:3411`（四分支 + seed TTL + clientIP TTL + seed/IP 容量淘汰）、`accept_server_rejects_replayed_seed_plain_and_prefixed` `:3505`（同 seed 两次连接第二次 `DuplicateSeed`，含 prefixed）、`accept_server_allows_same_ip_duplicate_when_not_strict` `:3563`、`seed_history_is_thread_safe_and_defaults_match_upstream` `:3580`。

### 2.5 Golden vectors 入单测

- 新测试文件 `src/golden_vectors.rs`（GPL 头 + 注明来源 commit `515c9365` / `vectors.json`），经 `lib.rs` `#[cfg(test)] mod golden_vectors`（`src/lib.rs:38-39`）挂载；硬编码常量未迁就实现。
- 覆盖：Case 1A/1B derive_key + RC4 keystream + 样例密文（`:52`、`:98`）；PRNG 原始流/顺序调用（uint64/int63/intn/range）+ Padding(32,64)/(32,8192)+Salted seeds（`:133`）；preamble 3A 完整 65B 线上密文逐字节 + 解析 + 后继 C2S keystream + server derived seed（`:211`）；prefixed 4A 123B 完整线字节（`:269`）；prefixed 4B 8B 短 prefix 补齐可复现 118B 完整线字节（`:324`）。全部 6 项通过，未修改任何向量。

### 2.6 顺修项

- `exit_identity` 两处统一为含 tag：`config.rs:207-220`（`psiphon://<region>/<protocols>/<tag>`），与 `Instance::exit_identity` `instance.rs:877-881` 一致；config 单测同步（`config.rs:243/249`）。
- `Cargo.toml` ring 注释纠偏（非 pure-Rust，`ring` 通过 `cc` 编译 C/汇编，musl 工具链仍需 C 编译器）：`Cargo.toml:10-15`。
- GPL 文件头补齐：`src/config.rs:1-21`、`src/instance.rs:1-21`、`src/server_entry.rs:1-21`、`src/russh_adapter.rs:1-21`（lib/ossh/golden_vectors 已有）。
- `validate_ossh` hostkey 合法 SSH wire 公钥预检（`russh::keys::parse_public_key_base64`，修 CROSS2 P1-4 断层）：`src/server_entry.rs:347-370`；夹具改真实合法 Ed25519 公钥（`server_entry.rs:412` 的 `SAMPLE_HEX` 与 hostkey 常量、`instance.rs:1122` 的 `TEST_HOST_KEY` = `AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn`）；新增 base64 合法但非 SSH wire 公钥仍被拒的用例（`server_entry.rs` 测试 `AAAAAAAAAAAAAAAAAAAAAA==` → `InvalidSshHostKey`）。

## 3. 未做 / 未验 / 偏差披露

- **真实 psiphond 回环双实例仍有待监工运行**：本会话只完成 `cargo build --examples`；未启动任何真实 psiphond/Go 进程，未声称实测网络通过。示例使用的 handshake 参数与既有 `loopback_dual` 已实测参数一致（未编造协议值）。
- 成功路径单测使用的 mock 通过 `#[cfg(test)] set_test_preferred_none` 强制 `none` KEX/cipher/mac 以让 raw mock 能应答 handshake；仅编译进测试，生产路径使用 russh 默认算法集。默认真实加密路径由 2.1 的 russh-server 集成测试覆盖到 OSSH+hostkey pin+JSON auth+handshake 尝试（因 russh 0.66.2 server 无自定义 global-request handler，断言 handshake 被拒而非成功）。
- **SeedHistory 淘汰近似**：实现为按插入时间 FIFO、无读/重复刷新 recency 或 TTL；上游用 LRU cache，混合流量下淘汰对象可能不同（已在 `src/ossh.rs:1268-1290` 文档说明）。
- **prefix 补齐随机源**：仅复刻上游 `ApplyPrefix` 对字面量 prefix 的 RNG 消耗（生成器先取一次 `Int63` 再 `Bytes`），golden 4B 逐字节验证通过；对会额外消耗 RNG 的复杂上游正则 transform 未建模（本 crate API 输入是具体 prefix 字节）。
- `Instance::dial_tcp` 状态语义已由“成功即 Connected”改为“成功置 Connecting（仅传输连通）”，相应原测试已同步修改；如外部曾依赖旧语义需同步调整。
- `start_reconnect` 任务仍是裸 `tokio::spawn`，未提供 Concord `ctx.tasks` 注入点（本任务未要求，沿用 SPIKE2_RESULT 遗留记录）。
- RSA-2048 hostkey pin 的单元测试未新增（现有单测用 Ed25519；真实 psiphond RSA-2048 pin 已在之前 loopback 实测，仍需监工复跑确认）。
- 未做 `sha2`/`hmac` 重复依赖去重（按指示风险>收益，保留 `sha2 0.11`、`sha2_10`（package sha2 0.10）与 `hmac 0.12` 现状）。
- `InstanceSession::disconnect()` 在 `stop()` 中为 best-effort 后台 spawn（无 Tokio runtime 时仅置 closed 标记），未阻塞同步 `stop()`。

## 4. 监工独立复跑（2026-12-23 CST，Hermes deepseek 施工后）

- `cargo test --offline` 独立复跑：**77 passed; 0 failed**（Doc-tests 0），与施工方计数一致。
- 真实 psiphond 双实例（`psiphond-loopback/{a-echo,b-echo}`，AllowBogons=true 副本，19001/19002）+ 新 Instance API example：
  - 并发双实例：`[a] OK endpoint=127.0.0.1:19001 echo_match=true marker=LOOPBACK-A-MARKER-7f3a`；`[b] OK endpoint=127.0.0.1:19002 echo_match=true marker=LOOPBACK-B-MARKER-9c21`；**RESULT=PASS ok=2/2**（kex=mlkem768x25519-sha256, hostkey=rsa-sha2-512, cipher=chacha20-poly1305@openssh.com，handshake tactics=true）。
  - `--kill-first`：A handshake 后 `stop()`，`kill_first: instance_a_stopped=true`，B 完整 echo 通过，**RESULT=PASS (a stopped after handshake, b echo verified)**。
- 收尾：psiphond 已停，19001/19002 无监听，无残留进程。第 3 节「真实回环待监工」一项至此关闭；其余未验项（SeedHistory FIFO 近似、ctx.tasks 未注入、sha2/hmac 未去重）不变。

## 5. CROSS3 Ember 复审修复（Hermes deepseek 第二轮，2026-12-22）

范围：仅修改 `psiphon-rust/src/{instance.rs,ossh.rs,golden_vectors.rs}` 与本文件；未改动 `psiphond-loopback/src/`、未启动真实 psiphond/生产进程。

### 5.1 P1-1 连接期孤儿任务

- 修法：`src/instance.rs:116-227` 新增 `CancelSignal`/`CancellableStream`（把取消变成 `ConnectionAborted` I/O 错误并唤醒挂起的 read/write）；`src/instance.rs:838-876` 把 `PsiphonSshSession::connect_over_stream` 放进 `tokio::spawn` 的可 abort 任务，`await_with_stop` 取消（stop/timeout/reset）时 `cancel()` + `abort()` + 100ms 有界等待 join 与 wrapper 释放（`ABORT_WAIT_TIMEOUT`，`src/instance.rs:348`），确保对端连接关闭且 russh 内部会话任务不再持有流。handshake 期取消路径同样走有界清理（`src/instance.rs:908-917`，兼修 P2-3）。
- 新测试：`connect_session_stop_closes_silent_peer_and_reaps_ssh_connect_task`（`src/instance.rs:1946`）——静默对端下 stop 后 500ms 内返回 `Stopped`，且对端 socket 读到 EOF/复位。

### 5.2 P1-2 持 connect_gate 的 disconnect 有界化

- 修法：新增本地策略常量 `DISCONNECT_TIMEOUT = 2s`（`src/instance.rs:345`，文档说明非协议参数）；`Inner::bounded_disconnect`（`src/instance.rs:518`）包住门内所有 disconnect await（`src/instance.rs:878,908,914,919`），超时即放弃继续；`InstanceSession::begin_disconnect` 后台 disconnect 同样加 2s 上限（`src/instance.rs:404`）。可注入测试超时/挂起钩子（`src/instance.rs:527-548`）。
- 新测试：`connect_gate_releases_when_cleanup_disconnect_hangs`（`src/instance.rs:2012`）——注入 50ms 超时 + 永不返回的 disconnect，首次 connect 返回 `Handshake` 错误而非挂死，第二次 connect 在 3s 内获得 gate 完成（无死锁），断言拨号 2 次。

### 5.3 P1-3 reset_sessions/link_changed 使在飞代际失效

- 修法：`reset_sessions`（`src/instance.rs:1227`）在非 `Stopped` 时递增 `task.generation` 再清会话/回 `Idle`；公开 `connect_session` 在入口把 `None` 代际钉到当前 generation（`src/instance.rs:740`），所有在飞检查按具体代际失效；新增 `SessionError::Reset`（`src/instance.rs:267`，`into_io` 映射 BrokenPipe）并由 `inactive_error` 区分 `Stopped`/`Reset`（`src/instance.rs:501`）；`store_session`/握手后检查均返回 `Reset` 且不缓存/不置 `Connected`。
- 新测试：`reset_sessions_during_handshake_invalidates_in_flight_generation`（`src/instance.rs:2279`）——mock 服务端停在 handshake，reset 后释放，断言返回 `Err(Reset)`、非 `Connected`、状态 `Idle`、无缓存会话。

### 5.4 P1-4 状态机归权

- 修法：`dial_inner`（`src/instance.rs:970-1023`）无论开始/成功/失败均先查活缓存会话：有活会话时不写 `Connecting`、失败不写 `Idle`、成功保持/恢复 `Connected`；`connect_session` 外层与门内缓存快路径恢复 `Connected`（`src/instance.rs:759-762,785-787`）。
- 新测试：扩展现有 `instance_connect_session_success_singleflight_and_direct_tcpip_echo`（`src/instance.rs:2703` 附近）——`Connected` 后 `dial_tcp` 失败仍为 `Connected`、成功仍为 `Connected`，缓存快路径在被扰动为 `Idle` 后恢复 `Connected`。

### 5.5 P1-5 SeedHistory 增量 purge

- 修法：`src/ossh.rs:1310-1321` 为 seeds/client_ips 各加按插入顺序的 `VecDeque` 队列与单调 `seq` 墓碑标识；`purge_expired`（`src/ossh.rs:1410`）仅弹过期队首/清理陈旧队首，均摊 O(1)；`insert`（`src/ossh.rs:1454`）容量淘汰 O(1) 弹最旧；同 seed 重复入队/旧 IP 记录用 seq 比对防止误删新记录。既有语义不变：重复 seed 仍不刷新 TTL/recency、不二次入队；四个既有语义测试保持绿。
- 新测试：`seed_history_large_table_incremental_purge_is_fast_and_correct`（`src/ossh.rs:3680`，10 万插入 + IP 表淘汰 + TTL 批量过期，宽松 10s 计时）；`seed_history_capacity_eviction_large_volume_is_amortized`（`src/ossh.rs:3748`，5 万插入 / 容量 1000 FIFO 淘汰与队列一致性）。

### 5.6 P2 顺修

- P2-6：新增 `ObfuscatorError::PrefixTooLong(usize)`（`src/ossh.rs:136`）；客户端 preamble/`new_client` 与服务端 `make_server_preamble_with_seed` 对 `prefix_bytes.len() > PREFIX_MAX_LENGTH` 报错（`src/ossh.rs:706,777`）。新测试 `prefix_longer_than_max_length_rejected_client_and_server`（`src/ossh.rs:3802`）。
- P2-7：`derive_key_digests` 暴露 `digest_0`/`digest_6000`（`src/ossh.rs:254`）；golden 1A/1B 补硬编码 `digest_0`/`digest_6000` 中间值（`src/golden_vectors.rs:68-85,128-145`）；新增 Case 3B（`src/golden_vectors.rs:294`，458B 整 preamble 的 first64/last32/sha256/post-ks/派生 seed，全部取 `vectors.json` 字面值）与 vector_set_5（`src/golden_vectors.rs:470`，C2S 各字段 + S2C 5608B 总 sha256 与 ident padding/KEX/NEWKEYS/post 线缆字段）。set5 由现有 pub API（`ClientConfig` 固定 seed + `enable_kex_extra_padding=false`，`ServerConfig` 默认 extra padding）完整复现，全部硬编码 `vectors.json` 值，无迁就实现。
- P2-2：`SessionError::is_permanent`（`src/instance.rs:279`）扩展为 `InvalidConfig` + `AdapterError::AuthRejected` + `AdapterError::Ssh(russh::Error::UnknownKey)`（hostkey pin 不匹配时 `check_server_key` 返回 false 的可靠错误）；新测试：`permanent_errors_include_hostkey_mismatch_and_auth_rejection`（`src/instance.rs:2111`）与 `start_reconnect_stops_on_auth_rejected_and_hostkey_mismatch`（`src/instance.rs:2128`，真实 russh server 下两类永久错误均只拨号 1 次并停止 reconnect、状态回 Idle、记录错误）。

### 5.7 原始验收计数

- `cd psiphon-rust && cargo test --offline`：
  - 原始尾行：`test result: ok. 87 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.20s`
  - Doc-tests：`0 passed; 0 failed`
  - 模块分布：`config` 9、`golden_vectors` 8、`instance` 26、`ossh` 23、`russh_adapter` 7、`server_entry` 14（合计 87；较上轮 +10 个测试）。
- `cd psiphon-rust && cargo build --offline --examples`：通过（exit 0）。
- `cd psiphon-rust && rustup run 1.100.0 cargo clippy --offline --all-targets`：0 warnings / exit 0。

## 6. 监工独立复跑（二轮 P1 修复后，2026-12-23 CST）

- Hermes ember 只读复审（`../CROSS3_HERMES_EMBER_REVIEW_SESSION.md`）：无 P0，5 项 P1 + 10 项 P2；Hermes deepseek 二轮已修全部 5 P1 与 P2-2/P2-3/P2-6/P2-7（见第 5 节）。
- `cargo test --offline` 独立复跑：**87 passed; 0 failed**（Doc-tests 0）；`cargo build --offline --examples` 通过。
- 真实 psiphond 双实例（a-echo/b-echo）复跑：并发 **RESULT=PASS ok=2/2**（双 echo_match=true，kex=mlkem768x25519-sha256/hostkey=rsa-sha2-512/chacha20-poly1305）；`--kill-first` **RESULT=PASS (a stopped after handshake, b echo verified)**。
- 收尾：psiphond 已停，19001/19002 无监听。剩余已知项：ctx.tasks 注入未做、SeedHistory FIFO 近似、sha2/hmac 未去重、其余 P2 见 CROSS3 报告；官方网络准入不承诺，Concord 合入前仍须收口 ctx.tasks。
