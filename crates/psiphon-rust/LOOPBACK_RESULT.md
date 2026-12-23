<!--
Copyright (c) 2026, psiphon-rust spike contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
SPDX-License-Identifier: GPL-3.0-or-later
-->

# LOOPBACK_RESULT：Rust 双实例真连自建 psiphond 实测

上游：`Psiphon-Labs/psiphon-tunnel-core@515c9365b86dda204e0759e870f2ba6690e043f4`（GPL-3.0-or-later）。
客户端：`psiphon-rust/examples/loopback_dual.rs`（GPL-3.0-or-later）。服务端由 `psiphond-loopback/run-loopback.sh start` 拉起，未修改任何 agy 配置/密钥/权限。
结论：**OSSH + SSH（hostkey pin + JSON 密码）+ psiphon-handshake 全链路双实例均通；direct-tcpip 到 127.0.0.1 echo 被服务端 bogon 防护按协议拒绝（AdministrativelyProhibited），属协议级阻断且证据确凿，非 Rust 代码缺陷。**

## 1. 实测链路（每实例）

读 `psiphond-loopback/{a,b}/server-entry.dat`（路径可用 argv 覆盖）→ TcpStream 连 `sshObfuscatedPort` → `ObfuscatedSshStream::new_client(keyword=sshObfuscatedKey)` → `PsiphonSshSession::connect_over_stream`（hostkey pin = `sshHostKey` 逐字节；JSON 密码 payload：随机 32 位 hex SessionId、`SshPassword=<sshPassword>`、`ClientCapabilities=["server-requests"]`、`SponsorId=721AE60D76700F5A`）→ `psiphon_handshake`（propagation=`24BCA4EE20BEB92C`、sponsor 同上、relay_protocol=`OSSH`、dial_duration 实测毫秒）→ `open_direct_tcpip(127.0.0.1, echo_port)` 发实例专属标记、收回校验。两实例并发（tokio 双 task + join）。密钥从不打印。

## 2. 原始输出（三次迭代，逐次修复后）

第 1 次（`client_build_rev="loopback-dual"`）——被服务端参数校验拒绝：

```text
[a] FAILED: a: psiphon-handshake: Psiphon SSH global request `psiphon-handshake` denied by server
[b] FAILED: b: psiphon-handshake: Psiphon SSH global request `psiphon-handshake` denied by server
RESULT=FAIL ok=0/2
```

服务端日志定因：`invalid param: client_build_rev: loopback-dual`（`server/api.go:1575` 要求 `isHexDigits`，`validateStringRequestParam#1839`）。改 `client_build_rev="515c9365"` 后服务端记 `handshake_completed=true`。

第 2 次——handshake 成功但响应解析失败：

```text
[a] FAILED: a: psiphon-handshake: JSON serialization/deserialization error: invalid type: map, expected a string at line 1 column 119
[b] FAILED: b: psiphon-handshake: JSON serialization/deserialization error: invalid type: map, expected a string at line 1 column 119
RESULT=FAIL ok=0/2
```

定因：`russh_adapter::HandshakeResponse.tactics_payload` 定义为 `Option<String>`，而上游 `protocol.go:959-975` 定义为 `json.RawMessage`，真实响应带 tactics 时为 JSON 对象。修源码：改 `Option<serde_json::Value>`。`cargo test` 58 passed（含新增路径的既有握手用例）。

第 3 次——handshake 与解析全通，卡在 direct-tcpip：

```text
[a] FAILED: a: direct-tcpip: russh error: Failed to open channel (AdministrativelyProhibited)
[b] FAILED: b: direct-tcpip: russh error: Failed to open channel (AdministrativelyProhibited)
RESULT=FAIL ok=0/2
```

## 3. 协议级阻断证据（direct-tcpip → 127.0.0.1）

服务端拒绝是设计行为，三重证据：

1. 代码路径：`handleTCPChannel`（`server/tunnelServer.go:5780`）对 IP 字面量跳过域名检查 → `isPortForwardPermitted`（`:5358`）：`!AllowBogons && (IsBogonDestination(remoteIP) || remoteIP == ServerIPAddress)` 即拒绝。`127.0.0.1` 既是 bogon（`common/net.go:402 IsBogonDestination`）又是本配置的 `ServerIPAddress`，双重命中。
2. 配置：两份 agy 生成的 `psiphond.config` 均未设 `AllowBogons`（默认 false，`server/config.go:559-561`）。按任务约束「不改 psiphond-loopback 配置」，不能加（注意：psiphond 是在 `run` 时读 config 文件；加字段需改文件，禁止）。
3. 上游自己的集成测试正是这么做的：`server/server_test.go:1516` 测试服务端配置显式 `"AllowBogons": true`，注释 `// Allow port forwards to local test web server.` —— 即官方承认回环 echo 测试必须开此开关（绕 bogon 防护）。

拒绝原因码：服务端 `rejectNewChannel` 一律回 `ssh.Prohibited`（AdministrativelyProhibited），与客户端报错一致（`tunnelServer.go:rejectNewChannel` 附近，注释明言 deliberately 不泄露具体拒绝原因，故服务端日志只有 info 级 `server_tunnel` 事件、无 debug 明细——这也是为何 logs 里找不到拒绝行）。

两实例 handshake_completed=true 各 2 次事件佐证：a（19:33:19/19:33:48，dial_duration 67/315ms）、b（同刻，67/305ms），candidate_number=1、relay_protocol=OSSH 均入账。OSSH preamble ↔ Go 服务端、RSA-2048 hostkey pin、JSON 密码认证、handshake 全链路已实证互通。

## 4. 修复清单（本轮改动，均在 psiphon-rust 内）

- `examples/loopback_dual.rs`（新增）：双实例并发客户端；`client_build_rev` 用 hex（服务端校验要求）；`--kill-first` 模式留作后续（本次在 direct-tcpip 阻断点未到该阶段，未执行一停一活 echo，仅代码就绪并编译通过）。
- `src/russh_adapter.rs`：`HandshakeResponse.tactics_payload: Option<String>` → `Option<serde_json::Value>`（对齐上游 `json.RawMessage`）。`cargo test`：58 passed, 0 failed（含 doc-tests）。

## 5. 解阻选项（供决策，未擅自执行）

- A. 在副本配置开 `AllowBogons=true`（需新建 loopback 副本目录生成新实例，**不动 agy 原配置**）：可完成 echo 往返 + `--kill-first` 一停一活全流程。
- B. echo 目标改走非 bogon、也非服务器 IP 的地址（如容器内另一网卡 IP 上起 echo lab）：`ServerIPAddress` 实际为 127.0.0.1，指向本机其他本地 IP 仍可能过 bogon 检查那一关—但 `IsBogonDestination` 对环回段的判定需实测；且会改变「本地 echo」的语义。
- 推荐 A 的副本方案：与上游 server_test 的做法一致、且不用牺牲任务给定的 127.0.0.1 语义。

## 6. 收尾状态

`run-loopback.sh stop` 已执行：a/b 均 STOPPED，`ps` 无 `bin/psiphond` 残留，19001/19002 无监听。`bin/psiphond` sha256=`0ca17f4e0783e64c31980d7d13aaa8ef2523e0297090673fa4f20b9838b5a959`（补 CROSS2 P2-3 缺失的指纹）。
