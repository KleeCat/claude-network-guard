# CNG v3.1.4 — A.7.5 Claude 流量到真实出口的离线证据门槛

**后续修正（2026-10-28）：** 本文记录的是**原版 A.7.5 的 42/42 离线测试**。由于 WFP 可能在连接建立前拒绝而没有已建立 socket 或上游出口，已在 [A.7.5.1 独立证据模型修正与 59/59 测试](A751-WFP-PRECONNECT-DROP-EVIDENCE-2026-10-28.md) 中分离拦截事件与代理出口证据。**请以后续修正为准**；两版均不构成真实 HOST 保护证据。  

**日期：** 2026-10-27（JST）  
**状态：** **42/42 纯离线模拟测试通过；真实 Claude 防直连仍 PRODUCTION NO-GO**。  
**安全边界：** 只修改私有仓库源文件/测试/CI，未运行 WFP EXE、网络探针、Windows 命令或真实 HOST 软件。FIX5/FIX6 原源码及实验虚拟机均不变。

## 1. 为什么不是“看到一个 IPv6 socket 就证明泄漏”

[A.6.1 HOST 被动快照](A61-HOST-FLOW-OBSERVATION-2026-10-27.md)有两类值得核查的 TCP 443 连接：

- `Claude Desktop`：**2 个** `V6_OTHER_OR_GLOBAL` socket。这是分类器排除了回环、ULA、链路本地等类别后的剩余桶，**不是公网实际出口证明**。
- `Claude Code`：**3 个** IPv4 `198.18.0.0/15` `FAKEIP_CANDIDATE` socket。可与常见 Fake-IP 做关联猜测，但**没有映射、TUN/流量重定向、代理路由和实际外部出口证据**。
- `Cowork`：本次匹配 TCP socket 为 **0**，应写作 `NOT_OBSERVED`，不能写作“无需保护”或“已拦截”。
- Mihomo 的 80 个 TCP socket、2 个 UDP 本地端点属于多应用共享代理，**不能逐个归给 Claude**。

用户先前 Clash GUI 显示被捕捉到的 Claude API/网站连接走 `ChatGPT/Claude` 节点，GitHub/日志域名走通用 `喵` 组；这是有价值的局部路由证据，但不等于“Claude 所有流量的最终出口均已证实”。

## 2. 新的严格证据结构（纯离线）

- [`a75_offline_egress_evidence.py`](a75_offline_egress_evidence.py) **不读取 HOST、网卡、WFP、Clash 或配置**。所有输入都只是结构化的假设案例。
- [`test_a75_offline_egress_evidence.py`](test_a75_offline_egress_evidence.py) 使用 **42 个虚构场景**测试未知值和相互矛盾的证据。
- 对任何一个模拟连接，至少要逐层区分：

| 层 | 不能省略的证据 | 缺少时的处理 |
| --- | --- | --- |
| 主体 | Windows Claude EXE 的准确身份；WSL 用 **Linux 内进程身份**；Cowork 要单独归因服务与真正的联网 actor | `OUT_OF_SCOPE` / `INCONCLUSIVE` |
| socket | 同一时间窗口内观察到该进程的对应 TCP/UDP 流 | `NOT_OBSERVED` 不等于拦截 |
| fake 地址 | `198.18/15` 的实际 Fake-IP 映射已逐流关联 | `FAKEIP_CANDIDATE_MAPPING_NOT_CORRELATED` |
| 系统边界 | socket 经过 TUN/代理或其它路径的关联证据 | `SOCKET_TO_TUN_OR_PROXY_BOUNDARY_NOT_EVIDENCED` |
| 代理入口 | 本地代理入口的实际可信进程身份（不是仅见监听名称） | `PROXY_INGRESS_OWNER_NOT_VERIFIED` |
| 规则选择 | 该**同一条**流的 `PROXY_NODE`、`DIRECT` 或 `REJECT` 结果 | 无法由其它域名的截图类推 |
| 独立出口 | 与同一条流、同一时间窗口关联的独立观察者/事件证据 | `INDEPENDENT_NETWORK_EGRESS_WITNESS_MISSING` |
| WFP 拒绝 | 若宣称已被阻断，还应有明确 Filter ID 的分类/丢弃事件 | 只见连接失败不算已证明拦截 |

### 关键保守原则

- 代理节点选择本身 **不等于独立出口证据**。仅看到 `DIRECT` 候选/规则，也**不等于已发生公网泄漏**。
- 证据确实显示同一个模拟案例最终走 `PROXY_NODE` 才能报告 `SYNTHETIC_PROXY_PATH_CONSISTENT`；直接出口案例需要独立捕获和同一流关联，才能报告 `SYNTHETIC_DIRECT_PATH_CONSISTENT`。
- `REJECT` 规则和真实出口相冲突（例如应当拒绝但观察到经过代理节点的出口）、`PROXY_NODE` 选择却观察到直接出站，都标记 `ROUTE_EGRESS_CONFLICT`，不能跳过矛盾数据。
- 如果共享 WSL 的 Linux actor 未被归因，则**不能用 Windows 的 `wsl.exe` AppID 代替**。对于 Linux actor，模型不错误地要求必须存在 Windows EXE AppID；这不构成生产 WSL 防火墙授权。
- 即使输入模拟证据全部“通过”，每个 `Assessment` 永远有：
  `host_mutation_authorized=False`、
  `real_world_protection_verified=False`、
  `global_no_leak_proven=False`、
  `real_world_direct_leak_proven=False`。

## 3. 真实 A.6.1 匿名事实在模型中的结果

`a61_observed_categories()` 仅把三项有记录的类别作为保守固定输入：

| A.6.1 项 | A.7.5 输出 | 解释 |
| --- | --- | --- |
| Desktop 2 个 IPv6 TCP 443 | **`INCONCLUSIVE`** | 没有逐个 EXE AppID+独立出口事件与同流关联 |
| Code 3 个 Fake-IP 候选 TCP 443 | **`INCONCLUSIVE`** | 同样缺 app/映射、TUN 与最终出口链 |
| Cowork 此刻 TCP 0 | **`NOT_OBSERVED`** | 单次快照无法证明 Cowork 永不联网 |

不能把这三行改写成 `SAFE` 或 `DIRECT_LEAK_CONFIRMED`。

## 4. 验证记录

- GitHub Actions [run 40497727742](https://github.com/KleeCat/claude-network-guard/actions/runs/40497727742) **SUCCESS**：
  - `Ran 42 tests`、`OK`
  - `A75_PYTHON_IMPORT_AND_CALL_ALLOWLIST_PASSED`
  - `A75_TESTS_COMPLETE_NO_HOST_OR_WFP_OPERATIONS`
  - `A75_TEMPORARY_PUSH_CORRECTLY_DENIED`
  - `A75_REPO_GUARDRAILS_ALL_OTHER_WORKFLOWS_PASSED`
  - `A75_NO_WFP_EXECUTION_OR_BINARY_ARTIFACT_UPLOAD`。
- 源码 SHA-256：`20AF8E813C969D267EBE0BA61A73207A89399306EAFD30F2C0DC0190E2C54821`。
- 测试 SHA-256：`7914A33918D34BA7240132C47DDDD610FC7D73769BBA3CB5B4C0E4D17C726518`。
- 已恢复工作流 [`cng-v314-a75-offline-egress-evidence-tests.yml`](../.github/workflows/cng-v314-a75-offline-egress-evidence-tests.yml) 为**仅手动 `workflow_dispatch`**。
- 第一次试验同样通过 40 项基础测试；审查时进一步修正了 WSL Linux actor 的证据归属及 `REJECT` 与上游实际路径矛盾处理，最终以 **42/42** 的第二轮通过为验收结果。

## 5. 尚未验证与安全停机线

本模型只说明证据之间的逻辑关系，**没有在 HOST 采集新的 WFP/网络日志，也没有让原 `CNG-WFP-Lab` 连上虚拟交换机**。真实端到端验证、Windows EXE ALE AppID、Cowork/WSL Linux 流量归因、代理故障 fail-closed、持久 WFP 生命周期与独立紧急恢复均仍欠缺。

任何实际使用新 WFP writer、启动实验 VM、改变 WSL 防火墙、修改 Clash、关闭或修改真实 Claude 的动作，都需要另行请求明确许可；真实 Claude 的任何修改或启停前必须先提醒用户正常退出并等待确认。

**结论：A.7.5 为下一次隔离测试建立了不会从“地址/规则截图”直接推断“已安全/已泄漏”的质量门槛，真实 HOST 保护保持 NO-GO。**
