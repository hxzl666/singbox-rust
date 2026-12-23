# RESULT C — 官方 server list + egress 筛选 + TLS-OSSH + meek unfronted（2026-12-23）

施工：Hermes CLI 六批（deepseek 主力），ember 交叉审核 server_list/tls_ossh，MoA 交叉审核 meek；Muse 监工验收与真连实测。clean-room 行为重写，GPL-3.0-or-later。未动生产。

## 新增/改动
- `src/server_list.rs`：官方列表下载（默认 `https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed`，webpki-roots 校验，HTTP CONNECT 代理走 `https_proxy` 环境变量，Range 断点续传）+ zlib 解压上限 + `signingPublicKeyDigest=sha256(公钥b64字符串)` 校验 + RSA PKCS#1 v1.5/SHA-256 验签（默认公钥同 sing-box outbound）+ 逐行解码坏行跳过计数 + `filter_entries(region, protocol)` / `region_counts`。
- `src/server_entry.rs`：typed 字段 tlsOSSHPort/meekServerPort/meekCookieEncryptionPublicKey/meekObfuscatedKey；`supports_protocol`（PASSTHROUGH 后缀剥离 + TLS-OSSH 特例）、`dial_port`、`protocol_uses_legacy_passthrough`、`validate_protocol`。
- `src/config.rs`：Protocol 扩展 OSSH / TLS-OSSH / UNFRONTED-MEEK-OSSH / UNFRONTED-MEEK-HTTPS-OSSH。
- `src/tls_ossh.rs`：passthrough message（HKDF+HMAC，v2 time-factor / legacy 两模式）注入 ClientHello random（自定义 rustls SecureRandom 按 [32,2,32] fill 序列注入，抓包测试锁定，序列不符降级真随机）；SkipVerify（靠 OSSH hostkey pin）；`TlsOsshDialer`。
- `src/meek.rs`：meek unfronted HTTP/HTTPS。NaCl box cookie（手写 curve25519-dalek+salsa20+poly1305，Go KAT 向量验证）+ obfuscator preamble 混淆 + Set-Cookie v4 会话更新（响应头即保存）+ keep-alive POST 轮询流 + chunked trailer 消费 + Range 206 续传 + shutdown 排空。HTTPS 按 capability 变体选 passthrough 模式，默认不发 SNI、ALPN http/1.1。
- `src/instance.rs`：relay_protocol 与 dial 端口按 protocols[0]，precheck 按协议校验。
- `examples/live_dual.rs`：下载/本地列表验签 → 双 region 并发 → direct-tcpip 到 ip-api.com 验出口国家；`--protocol/--list-file/--sni/--host`。

## 测试
- cargo test：142 passed / 0 failed（基线 89，新增 53）。
- 交叉审核：ember（server_list+tls_ossh）P0=0/P1=0/P2=12 组，报告 `../CROSS5_EMBER_REVIEW_SERVERLIST_TLS.md`；MoA（meek）P0=2/P1=2/P2=6，报告 `../CROSS5_MOA_REVIEW_MEEK.md`，其中 P0×2+P1×2 已修复并有回归测试，P2 未修（见未验项）。

## 官方真连实测（2026-12-23，本机出口；列表 426 条、跳过 0、27 个 region）
| 协议 | 双实例 | 结果 |
|---|---|---|
| OSSH（下载+验签端到端） | US 45.79.143.17 / DE 82.165.110.196 | PASS（首条即通） |
| TLS-OSSH | US 139.144.40.130 / DE 57.129.25.64 | PASS |
| UNFRONTED-MEEK-OSSH | US 74.208.179.142 / DE 57.129.25.69；复验 CA 154.21.146.115 / DE 57.129.2.59 | PASS（US 首批 8 条曾全超时，entry 可用性波动） |
| UNFRONTED-MEEK-HTTPS-OSSH | US 45.79.143.17 / DE 217.160.191.94 | PASS（首条即通；legacy passthrough 修复前大面积超时） |

出口国家均与所选 egress_region 一致（ip-api 回显）。

## 未验/未做
- fronted meek、QUIC-OSSH、Shadowsocks-OSSH、inproxy、tactics（transformed SNI/hostname、cookie padding 参数）、obfuscated session ticket、udpgw/UDP、server entry 签名（Ed25519）校验、列表持久化/ETag/定时刷新、discovery/DSL。
- meek P2：固定 100ms 轮询无退避/jitter、重试固定 3 次、cookie max padding 8192（上游默认 256）、alternate cookie-name/content-type 未实现、NaCl 临时密钥未 zeroize、header 总量/mpsc 背压上限。
- TLS session ticket 缓存未实现（重连全握手）；SecureRandom 注入耦合 rustls 0.23.49 fill 序列，升级须重验抓包测试。
- 长稳/吞吐/多实例并发压力未测；Concord/singbox 集成未接本批新协议。
