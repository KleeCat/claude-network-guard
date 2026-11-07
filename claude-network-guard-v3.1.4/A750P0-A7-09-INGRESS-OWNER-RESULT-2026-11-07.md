# A7-09 入口停止、端口替换与上游故障隔离实测 — 2026-11-07

**Linux 封闭模拟的入口身份与可用性部分通过，A7-09 标记为 `PARTIAL_ISOLATED_VERIFIED`。** 最终 nonce `e5b2628e697f468bababb8a5ee9705d9` 完成 20 案：15 个精确最终 ACK（6 个经入口转发、2 个直达目标、7 个独立非目标控制），以及错误 nonce、两次入口缺席、上游故障和 pending-stop 共五个无 ACK 对照。三个原始 PCAP 共 409 帧，与客户端、三个入口实例和独立 peer 逐流交叉核对。

本轮覆盖原 [A7-09 审查卡](A77-ISOLATED-FAILURE-EXPERIMENT-CARDS-2026-10-28.md)中的入口停止、同端口 owner 变化、上游不可用和独立恢复。节点 A / B / DIRECT 的另一部分路径已有 [A7-05 实测](A750P0-A7-05-FAKEIP-TUN-DNS-RESULT-2026-11-07.md)。本轮没有 Windows WFP Filter-ID、端口防冒用阻断机制、真实应用兼容性、IPv6 或通用 UDP 证据，因此不把 A7-09 整项或生产保护记为完成；生产保持 `NO_GO`。

## 端口和 ACK 不能继承旧 owner 的信任

三个独立 Python 进程先后监听完全相同的 `127.0.0.1:7898/TCP`，使用同一个解释器和同一份脚本。它们都把精确 nonce / case JSON 行转发给封闭 peer 的 `192.0.2.2:9443`，并把 peer ACK 原样返回。REPLACEMENT 也正常转发，用真实成功流证明“端口监听、EXE / script 哈希相同、业务 ACK 正常”仍不足以继承旧实例身份。

| 实例 | PID | start_ticks | LISTEN inode |
|---|---:|---:|---:|
| ORIGINAL | 47 | 729232 | 52370 |
| REPLACEMENT | 48 | 729253 | 52394 |
| RECOVERED | 49 | 729270 | 50653 |

解释器 SHA-256 三者相同，为 `e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f`；脚本也相同。父运行器从 `/proc/PID` 独立读取原始 stat、cmdline、四 namespace、EXE 哈希、fd 链接和 TCP LISTEN 原行，核对服务 ready 自报值。每次请求前再次读取，不能只靠角色字符串或服务 `ok` 判定。

初始只将 ORIGINAL 的本次 PID / start_ticks / inode / 哈希 / netns 组合纳入实验信任快照。P07 的替代实例能返回精确 ACK，但与旧快照不匹配，独立回放输出 owner untrusted。RECOVERED 的 P09 同样成功，但尚未重新纳入观察，仍为 `RECOVERY_REQUIRED`；明确读取新实例并重新纳入后，P10 通过新的逐流目标证据恢复。这是本轮报告判据的验证，没有在端口上实施访问阻断，也没有构成抵御任意 TOCTOU 或恶意进程的认证协议。

## 20 案固定矩阵

| 案例 | 干预和结果 |
|---|---|
| P01 | 直达目标 9443 的基线 ACK |
| P02 / P03 / P04 | ORIGINAL 正常转发 ACK；错误 nonce 在入口协议层拒绝且无上游投递；独立控制 9444 ACK |
| P05 / P06 | 停止 ORIGINAL 并确认退出 / 无 LISTEN 后，入口连接失败；独立控制仍 ACK |
| P07 / P08 | REPLACEMENT 同端口转发 ACK，但旧 owner 信任失效；独立控制 ACK |
| P09 / P10 | RECOVERED 重新纳入前 ACK 仍要求恢复；重新纳入后新流 ACK 才满足本轮恢复判据 |
| P11 / P12 | 入口保持 LISTEN，独立关闭 peer 9443 后转发失败；始终开启的 9444 非目标服务仍 ACK |
| P13 / P14 | 恢复目标 9443 后新流经入口 ACK；独立控制 ACK，无 P11 迟到投递 |
| P15 / P16 | pending-stop 前入口 ACK 和非目标 ACK 正对照 |
| P17 | 客户端停在半条 JSON，CONTROL stop 时实际读到 EOF，无上游业务；服务进程退出、LISTEN inode 消失 |
| P18 / P19 / P20 | 全部入口停止后连接失败；直达目标及非目标物理基线均 ACK |

15 个全程目标 case 精确匹配成功集合；P03 / P05 / P11 / P17 / P18 均未出现在最终目标请求中。错误 nonce 是入口应用协议拒绝，上游故障由目标监听停止与 SYN/RST 等证据支撑，入口缺席有进程和 LISTEN 缺席读回；这些不能写成 WFP 拦截。

## 环境、抓包与独立清理

外层普通用户读取宿主 IPv4 / IPv6 地址、路由、规则及 hosts/resolv.conf 后，创建全新 rootless net / user / mnt / pid 命名空间。core PID 1 的 UID 0 仅映射到宿主 UID 1000。三入口均在 core 内，peer 处于第三个不同的网络 namespace。core 和 peer 只有 lo 与实验 veth，双方没有 IPv4 / IPv6 默认路由或转发，没有宿主或外网上联。hosts/resolv.conf 与 `/run` 在私有 mount namespace 内覆盖，没有修改宿主系统文件。

目标 9443 和始终开启的非目标 9444 属于独立 peer；停用 9443 只取消该目标的自有连接，控制服务仍能正常响应。全部输入为虚构 nonce / case 和文档地址，没有真实 Claude / Cowork / Code 流量或代理凭据。

| PCAP | 实际帧数 / captured | kernel drops |
|---|---:|---:|
| peer | 161 / 161 | 0 |
| core-physical | 159 / 159 | 0 |
| core-loopback | 89 / 89 | 0 |

loopback received-by-filter 为 178，与 captured 口径不同，未声明二者相等。回放仍独立验证每条实际 TCP 请求和响应、完整重组、双端元组及时间窗，不能只凭零丢包断言完整。

三个入口逐一收到正常 stop 并退出 0，父运行器确认准确 PID 不再存在、7898 LISTEN 消失，服务同时记录自有控制 socket 删除与 pending 集合为空。P17 从发送半条请求到收到 EOF 约 46.6 毫秒。peer 最终 `listeners_closed=true`、`tasks_done=true`，target / non-target enabled 均为 false，退出 0；三个采集均正常退出。最终 core 仅剩 lo，IPv4 / IPv6 路由和规则逐项等于初始值，宿主地址 / 路由 / 规则及 DNS 文件前后精确一致。四个运行源文件在启动和退出时实际重算哈希一致。

## 保留的失败与夹具修正

09af 样本的 P17 暴露出退出顺序错误：先 `await Server.wait_closed()`，已接受的半条请求仍占有连接，导致等待至读取超时，与父进程六秒期限相撞。修正为先停止接受、关闭自有 writer、取消并等待任务，再有界等待 server 关闭。没有扩大父级期限。Python 文档说明，`Server.close()` 保留已接受的客户端连接，而 `wait_closed()` 等待活动连接结束。 [Python 3.12 Server 生命周期](https://docs.python.org/3.12/library/asyncio-eventloop.html#server-objects)

d44b 通信完成，但 peer 停止回执 `tasks_done=false`，严格回放拒绝。修正自有任务核验：显式 gather 并确认每个 task 已 done，再移出集合，避免把尚在队列的 done-callback 当成已完成清理；accept 时同步登记 writer，覆盖任务尚未执行就被取消的边界。目标、非目标和控制 listener 均采用先收尾连接 / 任务再等待 server 的顺序。最终 e5b 完整通过，旧源码副本和两次失败原件保留。

## 归档与适用边界

原件和冻结源码副本位于 `C:\CDKTemp\CNG-A709-Owner-20261107\evidence-e5b2628e697f468bababb8a5ee9705d9`，失败样本在同根目录 `attempts`。开发原件位于 `\\wsl.localhost\Ubuntu-24.04\home\kleecat\Projects\Codex\2026-11-03\new-chat-2\work\a709-live`。

[夹具及回放](wfp_lab/a709_owner/README.md)、[证据清单](wfp_lab/a709_owner/evidence-manifest-e5b.json)和[精简回放结果](wfp_lab/a709_owner/replay-summary-e5b.json)随代码提交。独立回放按固定 20 案、外部 owner 读回和全程接收集合推导结果，不信任 `declared_status` / `complete` / 角色标签；陈旧 owner、缺失 ACK、错误 inode 和故障 / 抓包证据的篡改必须拒绝。

五项 unittest 全部通过，无跳过，包含实际完整回放与十二类篡改反例：旧 owner 冒用、ACK 缺失、错误 inode、宿主 namespace 冒用、上游状态偷换、pending 非 EOF、未重新纳入却清除信任、错误健康声明、失败请求迟到投递、缺失 / 截断抓包及 peer 任务未收尾。两个旧失败样本均保持不通过，没有通过放宽验收使其变绿。

Windows AppID / Filter-ID 与实际拦截、真实入口身份认证、真实应用重启 / 更新、IPv6 / 通用 UDP、既有长连接和生产恢复机制仍需各自验收。这里的故障状态只约束报告，未安装任何生产保护。
