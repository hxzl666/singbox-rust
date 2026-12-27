# singbox-rust

Rust 原生实现的 sing-box 配置兼容内核。引擎、路由、DNS 与协议均在本仓库内实现，二进制名为 `sing-box`，包名为 `singbox-native`；内置 `crates/psiphon-rust` 为自研 Psiphon 核心。

当前版本：**v0.4.5**。许可证：GPL-3.0-or-later。

## 安装

预编译包见 [GitHub Releases](https://github.com/hxzl666/singbox-rust/releases)，每个 release 附 `SHA256SUMS.txt`，下载后先校验哈希再解压使用。v0.4.5 资产：

| 平台 | 资产 |
|---|---|
| Linux x86_64（musl / gnu） | `sing-box-v0.4.5-x86_64-unknown-linux-musl.tar.gz` / `-gnu.tar.gz` |
| Linux aarch64（musl） | `sing-box-v0.4.5-aarch64-unknown-linux-musl.tar.gz` |
| Linux armv7 / arm（musl） | `sing-box-v0.4.5-armv7-unknown-linux-musleabihf.tar.gz` / `arm-unknown-linux-musleabi.tar.gz` |
| Windows x86_64 | `sing-box-v0.4.5-x86_64-pc-windows-msvc.zip` |
| macOS x86_64 / aarch64 | `sing-box-v0.4.5-x86_64-apple-darwin.tar.gz` / `aarch64-apple-darwin.tar.gz` |

升级时下载最新 release 替换二进制即可，只升不降；替换前备份旧二进制与配置，替换后先 `check` 再重启服务。

源码构建（依赖 `ring`，含 C/汇编，交叉编译需目标平台 C 工具链）：

```sh
cargo build --release
./target/release/sing-box version
```

## 用法

```sh
sing-box run -c config.json     # 运行（省略子命令默认 run，默认读 config.json）
sing-box check -c config.json   # 只校验配置
sing-box version                # 版本（-v / --version 同）
sing-box generate uuid|rand|reality-keypair|wg-keypair|tls-keypair|vapid-keypair|ech-keypair
```

- `-D` / `--directory` 指定工作目录，`--config` 等同 `-c`。
- 日志级别由环境变量 `RUST_LOG` 控制；配置里的 `log` 段目前不生效。
- 配置为标准 JSON，**不支持注释**。

配置结构沿 sing-box JSON：`inbounds` / `outbounds` / `endpoints` / `route` / `dns`。最小示例见 [`examples/minimal.json`](examples/minimal.json)：

```json
{
  "inbounds": [
    { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    { "type": "psiphon", "tag": "psi-us", "egress_region": "US" }
  ],
  "route": { "final": "psi-us" }
}
```

## 功能

### 入站

socks、http、mixed、shadowsocks（AEAD + 2022，TCP+UDP，插件）、vmess（AEAD，TCP+UDP）、vless（TCP+UDP，xtls-rprx-vision，mlkem768x25519plus 加密）、trojan（TCP+UDP）、anytls、hysteria2、tuic、shadowtls（v1/v2/v3，detour）、snell（v1–v5）、mieru（TCP+UDP）、tun、tproxy、redirect（后三者仅 Linux）。

### 出站

direct、block、dns、selector、urltest、socks、http、shadowsocks（AEAD + 2022 TCP+UDP，simple-obfs / v2ray-plugin）、vmess（AEAD，TCP+UDP）、vless（TCP+UDP，vision，加密）、trojan（TCP+UDP）、anytls、naive（H2）、hysteria2、tuic、shadowtls（v1/v2/v3）、snell（v1–v5）、mieru（TCP+UDP）、masque（CONNECT-UDP / CONNECT-TCP / CONNECT-IP）、wireguard、openvpn、psiphon。

- **openvpn**：UDP/TCP 传输、客户端证书、AES-CBC+HMAC-SHA1 与 AES-GCM 数据通道、TAP 模式（DHCP/ARP）；已对 SoftEther/VPN Gate TCP 节点实测。长连接会话可能过期，过期后需重启进程恢复，暂无自动保活重连。
- **psiphon**：官方服务器列表、出口地区 `egress_region`、多实例并行（不同 tag 独立实例，可同时连不同国家）；协议 OSSH / TLS-OSSH / unfronted meek / meek-HTTPS，UDP 经 udpgw。fronted meek / inproxy 未接入。
- 出站 `detour` 仅 shadowsocks / shadowtls / snell / mieru 支持，其余类型填写会报错。
- tailscale endpoint 未实现。

### 传输与 TLS

- 传输：ws、httpupgrade、xhttp/splithttp、grpc（gun）。xhttp 为 Xray 线格式（stream-one / stream-up / packet-up），**仅 HTTP/1.1，无 H2/H3**。
- TLS：rustls、ALPN、insecure、自定义 CA；REALITY 客户端+服务端（vless/trojan/vmess/anytls，裸 TCP；X25519MLKEM768+X25519 密钥分享；鉴权失败 splice 到 dest）。
- REALITY 互通已于 2026-12-24 在悉尼主机对官方 sing-box 1.14.11 与 Xray 26.12.22 实测：vless+REALITY 入站/出站、带与不带 xtls-rprx-vision（内层 HTTPS）全方向通过；错误 short_id 被拒，未鉴权探测 splice 到 dest（证书已验）。

### 路由与 DNS

- 路由：sniff / resolve / hijack-dns 动作、逻辑规则、二进制 `.srs` 规则集、远程 http/https 规则集。
- DNS：local、udp（含 TC 回退 TCP）、tcp、tls（DoT）、https（DoH）、fakeip（仅 IPv4），4 种 strategy。

## 已知限制

原则：不支持的项显式报错，不静默忽略、不伪造结果。

- **未与上游实测互通**：shadowtls / snell / mieru 对官方二进制、masque 对真实服务端、`.srs` 对官方生成文件、`generate ech-keypair` 序列化、psiphon udpgw 对官方服务器、openvpn 对标准 OpenVPN 服务端（含 tls-crypt）。
- **协议缺口**：snell v6、mieru traffic_pattern、vless XUDP / multiplex、shadowsocks 2022 多用户、v2ray-plugin mux/quic、anytls UDP 与单会话多流、naive 服务端、wireguard 多 peer 并行。
- **Vision 0x02 direct**：明文 TLS 与 REALITY 裸 TCP 双向已实现；经 vless 加密或非 TCP 传输时维持 0x01，收到 0x02 显式报错。
- **ECH 不支持**；无 uTLS 指纹模拟（ClientHello 为 rustls 形态，`tls.utls.fingerprint` 被忽略）；REALITY 无 dest ServerHello/包长模仿、鉴权失败不 spider、无 ML-DSA-65。
- **路由/DNS**：process/wifi/network_type 等无元数据来源的匹配器不匹配；无 `dns.rules`、无 DNS 缓存；远程规则集无 `download_detour`；无 Clash API / experimental 控制接口，selector 不能经 API 动态切换。
- **透明代理**：tun/tproxy/redirect 仅 Linux，未在真实 root/路由环境完整验证；tun TCP 为最小用户态状态机。
- **配置生成脚本注意**：若用外部脚本重生成配置，手动加的入站/出站（如 psiphon、openvpn、额外端口入站）可能被覆盖丢失，生成后须核对完整入站清单再重启。

## 构建与发布

GitHub Actions（`.github/workflows/release.yml`）在推送 tag 时构建 8 个目标（Linux musl x86_64/aarch64/armv7/arm、Linux gnu x86_64、Windows x86_64、macOS x86_64/aarch64）并发布 Release 附 SHA256 校验和；也支持手动触发构建（仅 tag 推送发布）。

## 仓库结构

- `src/`：内核（引擎、路由、DNS、协议、传输、REALITY、TUN）
- `crates/psiphon-rust/`：Psiphon 核心
- `examples/`：配置示例

## 许可证

GPL-3.0-or-later（含内置 psiphon-rust）。
