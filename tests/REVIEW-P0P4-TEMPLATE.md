# 复审清单模板 P0–P4（singbox-rust）

用法：每轮复审复制本文件填写；结论只认证据（版本、测试对象、出口/日志、
未测清单），不认「应该没问题」。**P0–P4 全零才发版**（Clara 定），
任一非零：不打 tag、不部署，列修复项重审。

## 元信息

- 待审 commit / 分支：
- 基线 commit：（如 master 66e7828）
- 复审者 / 模型：（deepseek + muse 独立复审，注明账号）
- 日期：
- 测试对象：上游 sing-box 版本 / naiveproxy 版本 / 自连自（不算互通）

## 严重度定义

- **P0 阻断**：与上游不互通；认证绕过或错码（404/400/407）；padding 帧
  损坏/半包卡死/200 未 flush；check 放行 run 崩；静默吞参（bbr2/utls/
  出站参数）；非法 tls 字段放行；UoT 错路由。
- **P1 严重**：并发死锁/泄漏；>10MB 断流；detour 组合失败；双栈/IPv6
  失败；authority 优先级错；extra_headers 多值丢值；回归基线新增失败。
- **P2 一般**：连接轮换抖动；重连退避差；best-effort WARN 文案不全/刷屏；
  能力差距未在文档披露。
- **P3 轻微**：边界资源回收慢；配置提示不直观；残留字样（如 Concord）。
- **P4 建议**：日志排版、注释、非功能可观测。

## 每条缺陷必填

| 字段 | 内容 |
|---|---|
| ID / 严重度 | |
| 模块 | 入站 / 出站 / UoT / utls / check 校验 / 其他 |
| 上游预期 vs 实际 | 引上游文件/行为，不凭印象 |
| 最小复现 | 脱敏配置 + 命令 + check/run 退出码 + 对端版本 |
| 原始证据 | 日志片段 / 抓包摘要（头、前 8 帧 hex、ClientHello 字段） |
| 修复要求 | 需补的单测/互通编号（见 README-naive-utls-matrix.md） |
| 状态 | open / fixed@commit / wontfix（须 Clara 拍板） |

## 发版门 checklist

- [ ] P0=0、P1=0、P2=0、P3=0、P4=0（逐项计数附清单）
- [ ] 互通矩阵 P0/P1 项对真实上游 sing-box 全过（附 harness 输出）；
      naiveproxy 项过或明确标未测及原因
- [ ] check_matrix.py 全 agree（EXPECT_DIFF 逐条有理由）
- [ ] `cargo test` 全量与基线对比无新增失败（附数字）
- [ ] 能力差距（bbr2、utls best-effort、Cronet 指纹不可等价）已显式
      拒绝或 WARN + 文档披露，零静默吞参
- [ ] `rg -i concord` = 0
- [ ] 未测清单逐条列明（真机/部署/长跑等），不以子集冒充全量
- [ ] 部署另定目标与回滚（上一版二进制+配置备份、逐台验出口）

## 结论

- 判定：SHIP / NO-SHIP
- P0–P4 计数：P0= P1= P2= P3= P4=
- 未测清单：
