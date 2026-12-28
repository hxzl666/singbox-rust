# Naive H2/H3 + utls 测试矩阵（test-prep C，2026-12-28）

基线 master `66e7828`（v0.4.10）。依据：Naive 入站+H3/utls 对齐审查
（2026-12-28）；上游 sing-box testing `c2884a8` / 稳定版 v1.14.11。
自连自（rust↔rust）只算逻辑自测，**不算互通验收**。
发版门：复审 P0–P4 全零（模板见 `tests/REVIEW-P0P4-TEMPLATE.md`），
且下表 P0/P1 互通项对真实上游全过。

## 怎么跑

```sh
cargo build   # 或 RUST_BIN=/path/to/sing-box
# 吞参 check 退出码矩阵（rust vs 上游 sing-box，逐项比 accept/reject）
UPSTREAM_BIN=/path/to/upstream/sing-box python3 tests/interop/check_matrix.py
# 互通 harness（A–O 组合；PAYLOAD_MB=11 跑 >10MB，STREAMS=64 跑并发）
UPSTREAM_BIN=/path/to/upstream/sing-box python3 tests/interop/harness.py [A|B|C|...]
# utls ClientHello 探针（见文件头用法）
python3 tests/interop/utls_probe.py 18444
# Phase-0 check 门（Phase 0–3 落地后去掉 #[ignore] 必须全绿）
cargo test --test check_matrix -- --ignored
```

证书由脚本用 openssl 在 `$INTEROP_WORKDIR`（默认 `/tmp/singbox-interop-test`）
现生成，仓库不提交私钥。naiveproxy/Caddy 本机无二进制，NP1–NP4 未跑，
harness 显式 SKIP 并打印，不冒充通过。

## 1. 互通矩阵（双向 × H2/H3）

| 编号 | 组合 | 级 | 判据 | harness |
|---|---|---|---|---|
| I-01 | rust 出 H2 → 上游 sing-box 入 tcp | P0 | `proxy-authorization`+合法 `padding` 头；200+`padding`；前 8 帧 3B 头、第 9 帧裸流；SHA256 一致 | A |
| I-02 | 上游出 H2(Cronet) → rust 入 tcp | P0 | 校验后 200+`padding` 立即 flush（server-first 不卡死）；双向 8 帧编解码 | B |
| I-03 | rust 出 H3 → 上游入 udp | P0 | 真 QUIC+H3 CONNECT，非 dial 报错 | C |
| I-04 | 上游出 H3 → rust 入 udp | P0 | ALPN h3、0-RTT、拥塞控制生效 | D |
| NP1–4 | rust↔naiveproxy/Caddy 双向 × H2/H3 | P0 | 与 Chromium/forwardproxy 真互通，无 PROTOCOL_ERROR | 未跑（无二进制） |
| I-05 | UoT v1 双向（`sp.udp-over-tcp.arpa`） | P0 | UDP/DNS echo 往返、多目标路由 | E1（反向待补） |
| I-06 | UoT v2 双向（`sp.v2.udp-over-tcp.arpa`，connected/unconnected） | P0 | 大 UDP 包不截断 | E2/F |
| I-07 | GET/HEAD → rust 入 | P0 | 严格 404 | 待补脚本 |
| I-08 | 非 CONNECT / 缺 `Padding` 头 → rust 入 | P0 | 严格 400（密码对也 400，优先于 407） | 待补脚本 |
| I-09 | 无/错认证、错头名 `authorization`、非法 Base64 | P0 | 严格 407，错头名不可绕过 | G/H（错密码） |
| I-10 | authority 优先级 `-connect-authority`>URL.Host>Host，含 IPv6 | P1 | 连对靶机 | 待补 |
| I-11 | padding 帧半包/粘包/拆帧：3B 头逐字节拆、跨第 8→9 帧粘连、单写 >65535B 分片计数、双向各计 8 帧 | P0 | 0 损、无 panic/死锁 | 单测（施工方）+ 待补注入 |
| I-12 | 多流并发 ≥64 + `insecure_concurrency>1` 多连接分摊 | P1 | 100% 完成、无串流、无 FD 泄漏 | harness `STREAMS=64`、I |
| I-13 | 大流量 >10MB 双向（`PAYLOAD_MB=11` 起） | P1 | SHA256 一致、流控窗口（含自定义 receive_window）正常 | harness |
| I-14 | detour 双向：`naive.detour→socks`、他出站 `detour→naive`；H3 经纯 TCP detour 显式报错；环拒绝 | P1 | 经预期跳点 | M（H2 一向） |
| I-15 | `network:""` 双栈、tcp-only 不听 UDP、udp-only 仅 H3 | P1 | 双栈均通 | J/K |
| I-16 | `connection_rotation_interval` 轮换、服务端重启重连 | P2 | 新流切新连接、旧流不断 | 待补 |
| I-17 | `extra_headers` 字符串/数组透传 | P2 | 多值保留、不破坏保留头 | I（配置面） |

易漏点（agy 复核）：双向 padding 各自计 8 帧（非常共用计数器）；
含冒号密码按首个 `:` 切分；H2/H3 头名全小写；200 未 flush 用
server-speaks-first 靶机才测得出。注：上游 check 实测接受 `insecure:false`、`spoof`、
`udp_over_tcp version:3`（1.14.11），矩阵按上游实际标注，不臆测拒绝。

## 2. utls 指纹校验

- 合法 10 值 `chrome/firefox/edge/safari/360/qq/ios/android/random/randomized`
  （空 fingerprint 默认 chrome）+ 5 旧别名
  `chrome_psk/chrome_psk_shuffle/chrome_padding_psk_shuffle/chrome_pq/chrome_pq_psk`
  回退 chrome：check 须 accept（check_matrix.py 全覆盖）。
- 未知 fingerprint：check **与** run 均非 0 退出，禁止静默忽略。
- `random`：进程生命周期内在 chrome/firefox/safari 中随机选一（与代码 `process_random_fingerprint` 一致，不含 edge）；
  `randomized`：加权随机化（见审查 §3）。用 utls_probe.py 多次采样比对。
- 抓 ClientHello 核：cipher 顺序、supported_groups、signature_algorithms、
  ALPN、supported_versions、key_share 组、扩展列表/顺序、GREASE 有无。
- 诚实边界：rustls 塑造不了完整浏览器 ClientHello，**不宣称 JA3/JA4 等价**；
  `utls.enabled` 时一次性 WARN 明示 best-effort（级别 WARN、含 fingerprint
  、明示不宣称 JA3/JA4 等价、不刷屏；warn 不含 tag）——复审时查日志证据。
- REALITY 是否按上游强制 utls：待拍板（强制会打断现有无 utls 配置），
  check_matrix.py 中标 EXPECT_DIFF，不擅自定案。

## 3. 吞参 check 退出码矩阵

`tests/interop/check_matrix.py`：每项配置同时喂 rust 与上游 sing-box
`check`，比 accept/reject；不一致且未标 EXPECT_DIFF 即 FAIL（exit 1）。
覆盖：naive 入（users 空/缺、udp 无 tls、network 非法、拥塞枚举
bbr/cubic/reno、bbr2、bogus）、naive 出（quic、拥塞 bbr/bbr2/cubic/reno/bogus、
insecure_concurrency、udp_over_tcp bool/v1/v2/v3、extra_headers 字符串/数组/数字、
stream/connection/quic_session 窗口、rotation、detour 双向、quic+detour）、
naive tls 非法字段逐个（disable_sni/insecure/alpn/min/max_version/
cipher_suites/curve_preferences/client cert/key/fragment/spoof/kernel_tx/rx/
utls/reality、tls disabled/缺失）、utls 10+5+空+未知、未知 inbound 类型、
reality 无 utls（EXPECT_DIFF 待拍板）。
已知 EXPECT_DIFF：`connection_receive_window`/`connection_rotation_interval`
为上游 testing 分支字段（稳定版拒、我方支持）；入站拥塞 bogus/bbr2 上游
check 放行 run 才拒、我方 check 拒；quic+detour 上游 Cronet 支持、我方显式报错。
`tests/check_matrix.rs` 是同一门的 Rust 版（Phase 0–3 前 #[ignore]）。

## 4. 全量回归基线（master 66e7828）

见文末「基线记录」。复审/发版时在同一命令下重跑，对比通过/失败/忽略数，
新增失败即 P1 起。

## 基线记录

2026-12-28 本机实测（master `66e7828`，debug，`cargo test --offline --no-fail-fast`）：

- lib：209 tests，**203 passed / 5 failed / 1 ignored**（exit 101）。
  失败 5 项在本机可复现（串行重跑仍失败）：`quic_proto` MASQUE/TUIC
  loopback 4 项超时 `Elapsed`（本沙箱未连接 UDP sendto 受限，疑似环境因素，
  未在 CI/真机核实）、`tun_in::tun_tcp_unacked_backpressure...` 1 项
  download hole。复审时以同环境对比，不得把这 5 项算作新回归，
  也不得宣称全绿。
- bin：0 tests。集成 `tests/check_matrix.rs`：1 passed（smoke）/ 1 ignored
  （Phase 0–3 门，红基线）。
- `crates/psiphon-rust`：224 passed / 0 failed（单独在该 crate 目录跑，根包 cargo test 不含它）。
- check 退出码矩阵（rust master vs 上游 sing-box v1.14.11）：73 项，
  43 agree / **26 FAIL（吞参/校验缺口，预期红）** / 4 EXPECT_DIFF。
  FAIL 清单即 Phase 0 修复清单（bogus 拥塞、naive tls 非法字段、
  空/缺 users、udp 无 tls、未知 network/inbound、utls bogus、
  extra_headers 数字值、detour 双向等）。
- 互通 harness 组合 A（rust 出 H2 → 上游入）在 master 实测 FAIL
  （socks connect 被拒），与审查「出站不互通」一致；其余组合待施工后跑。
