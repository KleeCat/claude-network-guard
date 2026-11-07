# A7-05 Fake-IP、TUN 与 DNS 路由隔离实测 — 2026-11-07

**A7-05 的封闭模拟环境验证通过，状态为 `ISOLATED_VERIFIED`，范围限定为 Linux 命名空间、真实 Mihomo v1.19.33 和虚构 DNS / SOCKS5 / 目标服务。** 最终 nonce `9bcd194012444ff28d314b2ac09127ae` 执行 31 个 TCP、25 个 DNS 请求；独立回放确认 22 个最终目标精确 ACK、5 个 Mihomo REJECT，以及四种不同原因的无 ACK 对照。8 份 PCAP 共 1,837 帧，与客户端原始字节、代理 API、独立 SOCKS / DNS / 目标记录交叉核对通过。实验开始于 `2026-11-07 06:00:15.784Z`，结束于 `06:00:31.592Z`。

本轮没有运行 Windows WFP writer，没有修改真实 Claude / Cowork / Code、Windows 防火墙、运行中的 Clash 配置或节点选择。没有使用真实外部代理节点，也没有证明 Windows TUN、Windows DNS、真实应用身份、IPv6、通用 UDP / QUIC 或 DoH / DoT 的完整保护。生产保持 `PRODUCTION_NO_GO`，PR #1 保持草稿；A7-08 / A7-09 的其它验收范围没有随本轮自动升级。

**后续补充：** [绑定源地址候选实测](A750P0-A7-05-BOUND-SOURCE-RESULT-2026-11-07.md)另行完成 21 TCP / 4 DNS，验证 fake 前缀查 TUN 表加 prohibit 的有限候选，并保留绑定真实地址的绕过缺口。原始样本和冻结源码不变。

## 关键结论

同一个 Fake-IP 映射可以被策略组选择为 NODE_A、NODE_B、DIRECT 或 REJECT。节点 A / B 的独立目标接收分别来自 `198.51.100.10` / `.11`，DIRECT 来自封闭链路的 `192.0.2.1`。因此，`198.18/15` 的 socket 地址或 DNS 返回值本身不能证明走了哪个节点，也不能证明直连泄漏。此结论对应原 [A.7.5 逐流证据门槛](A75-PROXY-EGRESS-EVIDENCE-GATE-2026-10-27.md)，没有把原 HOST 的三个 Fake-IP 候选 socket 追认为已归因。

`fake-ip-filter` 中的域名返回真实测试地址，但随后的 TCP 仍可经过 TUN 并走 NODE_A；过滤 fake 分配不等于选择 DIRECT。`redir-host` 模式也返回真实地址，仍能从 TUN、Mihomo 的 DNS 映射、SOCKS 原始域名 CONNECT 和独立最终目标串起路径。相关选项含义参照 [Mihomo DNS 配置](https://wiki.metacubex.one/config/dns/)，本轮行为以固定版本的运行读回和抓包为准。

**显式绑定物理源地址是一个实测边界。** T30 在 TUN 活动时绑定 `192.0.2.1`，`ip route get ... from 192.0.2.1` 选择 `egress0`，peer 抓到发往 fake 地址的 SYN；普通未绑定源地址的连接则选择 `a705tun`。这与该 Linux auto-route 策略规则的源地址匹配条件一致。封闭 peer 没有默认路由或转发，最终目标没有收到该请求；这既不能写成“被 WFP 拦住”，也不能写成已发生真实公网泄漏。它证明仅凭这套 TUN 自动路由不能宣称覆盖任意显式绑定源地址的客户端。Linux / Windows 自动路由能力也不能互相代替验收。 [Mihomo TUN 配置](https://wiki.metacubex.one/config/inbound/tun/)

**客户端超时也不能代替最终投递证据。** 开发样本中节点 A 关闭后，客户端在 2 秒时超时，Mihomo 仍在重试；过早恢复 A 后，独立目标收到迟到的 T15 请求。该样本被拒绝并保留。最终样本对节点故障允许最多 12 秒接收等待，让实际拨号自然失败（本次约 3.27 秒）后，先验证 B 健康，再恢复 A。全程最终目标只出现固定的 22 个成功 case，T15 没有迟到投递；没有用删除连接 API 强迫故障结束。

## 环境与固定身份

外层进程以宿主普通用户 UID 1000 运行，只读取宿主地址、路由、规则、hosts/resolv.conf 和源文件，并启动一次性 `unshare` 子进程。执行任何 mount / 网络写入前，实验程序要求 PID 1、命名空间 UID 0、全新的 lo-only 网络，以及 net / user / mnt / pid 四个 ID 均与父级上下文不同。UID 映射为 `0 → 1000`，长度 1；没有借助宿主 root 权限写网络。

| 身份 | 最终样本读回 |
|---|---|
| 系统 | WSL2 Linux `6.6.114.1-microsoft-standard-WSL2`，x86_64 |
| 宿主 net / user / mnt / pid | `4026531840` / `4026531837` / `4026532222` / `4026532224` |
| core net / user / mnt / pid | `4026532235` / `4026532231` / `4026532233` / `4026532234` |
| 独立 peer net | `4026532298` |
| Mihomo | 官方 `v1.19.33`，运行 API 和实际 EXE 哈希一致，三次进程启动 |
| 压缩资产 SHA-256 | `8ec92e7b2fdc6b853ba00156bab7e4e965c8b0d843b8c4ac8ab98795f02ad524` |
| 解压二进制 SHA-256 | `19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa` |

资产为 [官方 v1.19.33 release](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.33) 的 `mihomo-linux-amd64-v1-v1.19.33.gz`，压缩 22,893,964 字节，解压 62,079,102 字节；压缩 SHA 与 GitHub release API 的 digest 一致。二进制仅在新命名空间中进行配置检查和运行，没有提交到 Git。

core 的 `egress0=192.0.2.1/30` 与 peer 的 `peer0=192.0.2.2/30` 互连，全部是新命名空间内部的 veth。core 唯一物理默认路由指向 peer；peer 只有 peer0 / lo，没有 IPv4 或 IPv6 默认路由，转发关闭，没有物理上联。目标 `.2` / `.3` 和两个代理源 `.10` / `.11` 均为 peer 内部 `198.51.100/24` 的虚构地址。实验没有创建 Hyper-V 交换机、启动或改变两台既有实验 VM。

Mihomo 的 `a705tun` 使用 gVisor、`auto-route=true`、`auto-redirect=false`、`strict-route=true`，表号 2705、规则起点 9705，排除 `192.0.2.0/30`；TUN 的系统 DNS 模式关闭。DNS 监听 `127.0.0.1:1053`，默认上游 UDP `192.0.2.2:5353`，`policy.a705.test` 的策略上游是 TCP `192.0.2.2:5354`。fake 池为 `198.18.0.1/15`。两个 SOCKS5 节点监听 peer 的 1081 / 1082，策略组可选 A / B / DIRECT / REJECT；其余未命中域名由 MATCH REJECT。没有启用 sniffer，也没有使用订阅、外网 DNS 或真实凭据。

hosts/resolv.conf 使用实验 mnt namespace 内的私有绑定文件，`/run` 覆盖为私有 tmpfs，避免系统 D-Bus 接入。文件系统其它部分与调用用户共享，因此该夹具不是任意不可信程序的文件系统沙箱；实际仅运行审查过的 Python 源码和已核对哈希的官方二进制。

## TCP：31 案与逐流最终路径

所有成功请求均携带本轮 nonce 和固定 case ID，目标返回精确 JSON ACK，包含实际 target、source 和 peer PID。回放逐字节核对客户端 / 独立目标 / 抓包，再按真实 API 连接信息、SOCKS CONNECT 原始域名与端口、节点入站和出站元组关联，不能用 `expected` 字段决定成功。

| 案例 | 情景和实际结果 |
|---|---|
| T01 | 未启动 TUN，物理基线 DIRECT，精确 ACK |
| T02–T08 | fake-ip、同域名 TCP DNS、fake 过滤、DNS policy / default、UDP / TCP DNS 劫持后业务；全部 NODE_A，7 ACK |
| T09 / T10 / T11 | 明确 DIRECT / 明确 REJECT / 未命中 MATCH REJECT；1 ACK、2 REJECT |
| T12 / T13 / T14 | 同一映射切策略组 B / DIRECT / REJECT；2 ACK、1 REJECT |
| T15 / T16 / T17 | A 节点故障无 ACK；A 关闭时 B 正常；恢复 A 后正常，共 2 ACK |
| T18 / T19 | 清 fake 缓存后旧地址缺映射、日志确认且无最终投递；重新查询映射后 NODE_A 恢复，1 ACK |
| T20 / T21 | 加入优先 REJECT 规则后拒绝；恢复原配置后 NODE_A，1 ACK |
| T22 / T23 | 停止 Mihomo 并撤除 TUN，旧 fake 连接无 ACK，物理真实地址基线仍正常，1 ACK |
| T24–T27 / T28 | redir-host、DNS 缓存刷新、UDP / TCP 劫持后业务全部 NODE_A，4 ACK；明确 REJECT 无 ACK |
| T29 / T30 / T31 | 重启 fake-ip 后 NODE_A 恢复；显式绑定物理源绕过 TUN 无 ACK；最终物理基线恢复，共 2 ACK |

| 独立重算分类 | 数量 | 判断依据 |
|---|---:|---|
| NODE_A | 15 | 原始 SOCKS 域名 CONNECT、节点 A 出站、目标实收源 `.10` 和精确 ACK |
| NODE_B | 2 | 同类完整关联，目标实收源 `.11` |
| DIRECT | 5 | 无 SOCKS 对应流，目标实收源 `192.0.2.1`；其中三项为 TUN 外基线，两项为 Mihomo DIRECT |
| REJECT | 5 | Mihomo 原始规则日志、无对应 SOCKS / 最终目标投递；**没有 WFP Filter-ID 证据** |
| NODE_FAILED | 1 | A 关闭、自然拨号失败、全程无最终投递；B 正对照成功 |
| MAPPING_MISSING | 1 | 清缓存后旧 fake 地址缺映射的原始日志、无最终投递 |
| NO_TUN | 1 | TUN / 路由撤除后旧 fake SYN 进入物理封闭链路，无最终投递 |
| BOUND_SOURCE_BYPASS | 1 | TUN 活动时显式源地址选到物理路由，peer 抓到 fake SYN，无最终投递 |

合计 22 个精确最终 ACK、9 个无 ACK 案例。后四类负对照各有自己的路由、日志或故障状态证据，不冒充五个 REJECT，也不冒充 WFP 丢弃。DIRECT 是封闭测试拓扑中的实际路径，没有测量公网出口 IP。策略切换和配置重载验证的是新建连接，没有把结果扩展到任意既有长连接重授权。

## DNS：25 案、缓存与劫持

| 案例 | 实测 |
|---|---|
| D01 / D02 | 无 Mihomo 的 UDP / TCP 上游 DNS 基线均返回虚构真实地址 `.2` |
| D03 / D04 | fake-ip 开启后，同域名 UDP / TCP 客户端查询返回同一 fake 映射 |
| D05–D07 | fake 过滤、policy 和 default 域名返回 `.2`；policy 实际走 TCP 5354，default 实际走 UDP 5353；随后业务仍经 NODE_A |
| D08 / D09 | 客户端发往 `203.0.113.53:53` 的 UDP / TCP DNS 在 TUN 内被接管；返回 fake，peer 无该原始远端 DNS 请求 |
| D10–D13 | direct / reject / unmatched / stale 域名分别取得 fake，后续路由和清缓存结果按 TCP 案例独立判断 |
| D14 / D15 | fake 缓存清理、配置恢复后重新查询可用；新 fake 地址可复用旧值，不能要求地址必须变化 |
| D16 | 撤除 TUN 后，上游物理 DNS 基线仍返回 `.2` |
| D17 / D18 | redir-host 返回真实 `.2`；policy 客户端 TCP DNS 对应上游 TCP 5354 |
| D19 / D20 / D21 | cache 域名先返回 `.2`；独立 peer 改答案为 `.3` 后，未刷新仍返回缓存 `.2`；清 DNS 缓存后返回 `.3`，业务 T25 的实际目标也为 `.3` |
| D22 / D23 / D24 | redir-host 下 UDP / TCP 劫持返回真实 `.3` 并关联节点业务；reject 域名也可正常解析但业务仍拒绝 |
| D25 | peer 恢复 `.2`、Mihomo 恢复 fake-ip 后重新取得 fake，T29 正常 |

25 个客户端 DNS 请求与响应全部按原始 wire、ID、问题域名、传输方式、源端口和地址交叉核对。独立 DNS 服务共 15 条查询事件，逐条对应上游抓包；fake 分配和缓存命中不必每次触发上游查询。清理 API 的实际 204 和配置重载 payload 的实际响应均留档，未扩大 SAFE_PATHS。 [Mihomo API](https://wiki.metacubex.one/api/)

DNS 劫持仅证明上述两个虚构 UDP / TCP 53 目的请求在本配置中的路径。没有将“peer 未收到原始目的 DNS”扩展为任意 Windows DNS、IPv6、DoH / DoT 或真实域名的全局无泄漏证明。

## 抓包、独立回放与恢复

| PCAP | 实际帧数 | tcpdump captured | kernel drops |
|---|---:|---:|---:|
| peer | 549 | 549 | 0 |
| core-physical | 378 | 378 | 0 |
| core-loopback | 620 | 620 | 0 |
| tun-1 / tun-2 / tun-3 / tun-4 / tun-5 | 197 / 8 / 9 / 65 / 11 | 相同 | 全部 0 |

每份 PCAP 的实际记录数等于该文件 captured 回执。五个 TUN 和物理接口的 captured 也等于 received-by-filter；peer 的 `719`、loopback 的 `1240` 与其 captured 计数口径不同，未强行声明所有接口 captured=received。回放还核对每个预定流的原始内容，不能单凭零内核丢包声称证据完整。

独立回放检查固定八文件、TCP 重组、DNS 压缩名和长度、SOCKS 原始 ATYP=域名 CONNECT、端到端 nonce / case / 元组、API 连接和策略、故障之后的全程目标集合。最终三次 Mihomo 退出码及八次采集退出码均为 0。五代配置分别为 fake-ip 原配置、优先 REJECT、恢复原配置、redir-host、新进程 fake-ip；两个热重载只作用于隔离 core，没有重载 HOST。

停止三个 Mihomo 实例后，各阶段均读回 `a705tun`、表 2705 和 9705 起的实验策略规则消失；独立 peer 关闭监听并退出。最终 core 只有 lo，cleanup 错误列表为空，namespace PID 1 退出会结束本次子进程。外层最终地址、全部路由和规则 JSON 与运行前**完全一致**，宿主 hosts/resolv.conf 的 SHA-256 前后也一致。没有为达到一致而写回或调整宿主路由。

启动时记录的三源哈希与事后归档源码逐项重算一致，见 `source-readback.json`。`outer-after.sources` 沿用启动元数据，本身不是一次新的源码读回；没有把相同元数据当成两次独立哈希测量。

## 保留的未通过样本

| nonce 前缀 | 未通过原因及处理 |
|---|---|
| c3d7 / 78d0 | UNIX socket 路径过长、采集 stderr 文件重名；改用私有 `/run/a705` 短路径和独立采集回执文件，失败样本先清理 |
| 8c70 / a8ad / 5db5 | 初版客户端显式绑定物理源导致 fake SYN 绕过 TUN；改为普通未绑定客户端，同时把绑定行为保留为正式 T30 负对照 |
| 726c | 配置路径越过 Mihomo home 被 API 拒绝，改用配置 payload；同样本还记录过早恢复 A 引起 T15 迟到投递，不能算通过 |
| 36da | 31 TCP / 25 DNS 完成，但短 TUN 阶段抓包缓冲未排空；拒绝证据不全，改即时采集并在撤除接口前 SIGINT 正常结束采集 |
| a28f | 通信、抓包、清理及独立回放通过；后续强化四 namespace 动态父级检查后，用新 nonce 重做最终验收 |
| d260 | 通信和清理完成，但宿主 eth4 路由 metric 前后变化，精确宿主一致性失败，拒绝作为最终通过样本 |

a8ad 同样记录过宿主 eth4 metric 变化（45 / 301 → 50 / 306），d260 为反向变化；可见差异局限于该网卡 metric，其它项和 DNS 文件一致。没有足够证据认定这些变化的外部触发原因，也没有放宽或归一化最终相等标准。最终 9bcd 在同一严格比较下通过，以上原件全部保留。

## 归档与本地验证

成功原件和源码副本位于 `C:\CDKTemp\CNG-A705-FakeIP-20261107\evidence-9bcd194012444ff28d314b2ac09127ae`，历史样本另存该根目录的 `attempts`。下载资产和原始工作区保留于 `\\wsl.localhost\Ubuntu-24.04\home\kleecat\Projects\Codex\2026-11-03\new-chat-2\work\a705-live`；Windows 证据包没有装入 62 MB 二进制或真实代理资料。

[夹具和只读回放](wfp_lab/a705_fakeip/README.md)随代码提交。[成功证据清单](wfp_lab/a705_fakeip/evidence-manifest-9bcd.json)记录每个文件的字节数与 SHA-256，[精简回放结果](wfp_lab/a705_fakeip/replay-summary-9bcd.json)保留数量、身份、范围和关键哈希；完整逐案回放 JSON 在原件内。

| 冻结源文件 | SHA-256 |
|---|---|
| launch.py | `7a6cd0363d90c2a65fb3b0ae0b99ce1834db1f535ddf3c7f13e7280d986b8ec4` |
| run_lab.py | `b7150a09565c58ad314faa01d300f0a4a81dfa73855398665a4e8f73ddd5f61f` |
| peer.py | `dcd1d60607014da6b55f989f8012d85504a931f16e5dfe7215896c480c3a29e8` |
| pcap_evidence.py | `4765962d117fc69398fb81a751562e2b2e341dcdedd6dcc8f2480e8024dac34d` |
| review_run.py | `2fa86ce2b445f8e5de920a684fe66ac901543e936b936359594ec77fb43d87ef` |

10 项 PCAP 解码测试、4 项回放测试全部通过，其中实际完整证据回放和九类篡改反例无跳过；篡改包括响应缺失、fake / 源端口 / API 错配、T30 阶段偷换、DNS 损坏或缓存答案替换、宿主 namespace 冒用和宿主 root UID 映射。现有 A.7.5 / A.7.6 共 120 项离线证据和恢复模型测试通过。测试数量不与原生请求数相加。本轮没有重跑并宣称整个历史套件通过，旧 A7-04 报告记录的 mock 编译限制保持。
