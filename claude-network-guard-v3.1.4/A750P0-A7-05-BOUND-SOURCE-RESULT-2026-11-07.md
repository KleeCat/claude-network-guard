# A7-05 绑定源地址与 Fake-IP 前缀候选补充实测 — 2026-11-07

**封闭 Linux 补充验证通过。** nonce `d0cd9ffd1abf4f8c926d381508367988` 完成 21 TCP / 4 DNS，独立回放重算 12 个最终精确 ACK、3 个 Mihomo REJECT、4 个原配置绕过和 2 个本地 PROHIBIT。五份 PCAP 共 793 帧、六条 SOCKS 到最终目标关联通过。此候选仅约束 fake 目的前缀，绑定真实地址的绕过仍存在；生产保持 `NO_GO`。

这是对[最初 A7-05 实测](A750P0-A7-05-FAKEIP-TUN-DNS-RESULT-2026-11-07.md)发现的 T30 的因果补充。原 31 TCP / 25 DNS 的冻结源码、证据和结论没有被替换。使用同一哈希固定的官方 Mihomo v1.19.33，在全新 rootless net / user / mnt / pid namespace 内运行；peer 仍无上联、无默认路由、无转发。没有改宿主 WFP、系统 DNS、Clash 配置、节点选择或真实应用。

## 候选与实际覆盖范围

仅向实验 core 的 RPDB 增加两条自有规则：

```text
9702: to 198.18.0.0/15 lookup 2705
9703: to 198.18.0.0/15 prohibit
```

本机 local 表的 priority 0 保留，候选先于原 Mihomo 的 9705 起规则。对本轮实际分配的 `.4` 以上非本机 fake 地址，先查 TUN 表；查不到时由下一条 prohibit 结束，避免继续落到 main。安装时先加禁止后加查表，撤除时先删查表后删禁止。原始 JSON 精确读回 priority、src、dst / dstlen、table 和 action，所有变更只作用于新 namespace。规则扫描顺序及 prohibit 语义参照 [iproute2 的 ip-rule 手册](https://man7.org/linux/man-pages/man8/ip-rule.8.html)。

没有使用“将物理源地址的所有出站都送回 TUN”的宽规则。真实 SOCKS 上游 `192.0.2.2` 和 DIRECT 解析后的 `198.51.100.2` 不匹配 fake 前缀；实测 DIRECT 仍正常，未产生代理自身出站自环。该候选不提供进程身份识别，也不约束绑定真实地址的连接。

## 固定 21 TCP / 4 DNS 矩阵

| 案例 | 独立观察结果 |
|---|---|
| B01 | 无 TUN 的绑定真实地址物理基线，精确 ACK |
| B02 / B03 | 原配置：绑定 fake 的 SYN 进入物理链路、无目标 ACK；普通 fake 经 NODE_A 成功 |
| B04 / B05 | 候选活动：绑定 / 普通 fake 都进入 TUN，经 NODE_A 成功 |
| B06 / B07 | 绑定同一 fake，选择 NODE_B / DIRECT，各有精确最终 ACK |
| B08 / B09 / B10 | 策略组 REJECT、明确域名 REJECT 均拒绝；明确 DIRECT 域名仍成功 |
| B11 | **候选和 TUN 均活动、SELECT=REJECT 时，绑定真实 `.2` 仍物理直达并收到 ACK** |
| B12 / B13 | 撤除候选：绑定 fake 的物理绕过恢复；普通 fake 仍进入 TUN 命中 REJECT |
| B14 | 重装候选并恢复 A：绑定 fake 经 NODE_A 成功 |
| B15 / B16 | TUN 停止、两条候选保留：绑定 / 普通 fake 均 errno 13，物理及 peer 抓包无对应 SYN、无最终目标投递 |
| B17 | 同一停止阶段，绑定真实地址物理控制成功 |
| B18 | 再撤除候选、TUN 仍停止：绑定 fake 的物理 SYN 再现 |
| B19 / B20 | 重新启动原配置：绑定 fake 绕过再现，普通 fake 经 NODE_A 恢复 |
| B21 | 全部停止后，绑定真实地址物理基线成功 |

四个 DNS 请求为初始 proxy / reject / direct fake 分配及重启后的 proxy 分配；两条独立上游查询对应原始 DNS 报文。没有将 fake 分配次数误当成上游 DNS 次数。

12 个最终 ACK 分别是 NODE_A 5、NODE_B 1、Mihomo DIRECT 2、物理 DIRECT 4。三个 REJECT 来自 Mihomo 日志；两个 PROHIBIT 由本实验 Linux 规则和无物理 SYN 支撑。四个 BYPASS 明确是 fake SYN 走封闭物理链路，peer 无转发，因此无业务 ACK。它们没有被记为 WFP 拦截，也没有被记为真实公网泄漏。

## 独立证据与清理

回放从固定计划重新判断所有 case，不使用 runner 的 `expected` 或 `complete` 作为验收。成功流核对原始 nonce / case / ACK、客户端及独立目标元组、API per-flow host / chains、SOCKS 原始域名 CONNECT，以及 TUN / physical / peer 的字节。全程目标集合精确为 12 个成功 case，没有负案迟到投递。

TUN 停止后表 2705 无路由，两条候选仍有精确读回；B15 / B16 除了 route-get 失败和 socket errno 13，还要求物理与 peer 抓包完全没有对应源端口 SYN。撤除候选后物理 SYN 恢复，形成前后对照。对 B11 则要求实际物理目标 ACK，且 API 中没有该流，不能将这个剩余缺口隐去。

五份 PCAP 的实际帧数与各 captured 回执一致，kernel drops 均为零。日志写出时间与收包时间分别处理：B17 的 peer 日志写出比客户端结束晚约 47 微秒，但在 core 完成观察前，并且 `peer_after` 目标计数精确增加一；实际 PCAP 请求和 ACK 仍必须严格落在客户端调用时窗，没有加任意时间宽限。

两个 Mihomo 实例、peer 和五个采集进程正常退出，最终 core 只剩 lo。新增规则明确删除，最终规则和路由逐项等于同轮初始值。外层分别读取宿主 IPv4 / IPv6 的全部路由和规则、地址及 hosts/resolv.conf，前后完全一致；四个运行源文件在启动和退出时实际重算哈希，也完全一致。

首次 c6be 在 B11 遇到 Mihomo `/connections` 的合法 `connections=null`，工具误作可迭代数组而中止；修正为 null 正规化为空集合，并保留非 null 必须为 list 的校验。ac4b 通信完成但宿主 eth4 metric 前后变化，被严格拒绝作为通过样本。两次均保留原件，未归一化宿主差异。最终 d0cd 通过所有门槛。

## 归档与验证

成功证据与冻结源副本位于 `C:\CDKTemp\CNG-A705-Bound-20261107\evidence-d0cd9ffd1abf4f8c926d381508367988`，历史样本位于同根目录 `attempts`。工作原件位于 `\\wsl.localhost\Ubuntu-24.04\home\kleecat\Projects\Codex\2026-11-03\new-chat-2\work\a705-bound-live`。

[候选夹具](wfp_lab/a705_bound/README.md)、[证据清单](wfp_lab/a705_bound/evidence-manifest-d0cd.json)和[精简回放结果](wfp_lab/a705_bound/replay-summary-d0cd.json)随代码提交。四项回放测试通过，无跳过，包含完整真实样本及十二类篡改反例；其中在 B15 的 PCAP 副本插入合法结构的物理 SYN、同步修改 captured 数量后，仍被“PROHIBIT 不得有物理 SYN”的语义检查拒绝。

结论限定为：这两条 fake 前缀候选在本 Linux 模拟配置中覆盖了绑定源地址的 fake 流，并在 TUN 撤除时阻止它们回落物理路由。绑定真实目的、应用身份级约束、Windows WFP / TUN 和真实应用覆盖仍需各自验收。
