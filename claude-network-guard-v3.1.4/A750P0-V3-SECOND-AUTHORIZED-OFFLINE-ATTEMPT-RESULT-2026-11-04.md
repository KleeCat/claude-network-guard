# V3 第二次授权离线操作：Guest 入口被执行策略拒绝

后续历史更新：用户继续指示后，第三次单次操作确实启动候选，实际执行 15 次，第 15 次 UDP 超时触发失败。见[第三次操作与证据恢复记录](A750P0-V3-THIRD-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。下文保留第二次结束时的事实和范围，不代表后续未启动。

2026-11-04 JST。用户单独批准启动指定零网卡 Guest，用补齐作业诊断的入口再执行一次固定 30 次回环实验；无法证实进程树回收时允许关闭准确 VM，明确禁止自动重跑。本次单次操作已结束，指定 VM 为 **Off、0 网卡**，没有第三次运行。

## 实际结果与证据边界

Guest 身份、Windows 版本、时区和两个既有 Probe 哈希通过前检。远程任务随后失败；这次在任务删除前保留了父、子任务的 `Failed` 状态及未截断原因：系统执行策略拒绝加载本次包中的 `A750P0-V3-GUEST-RUNTIME-REVIEW.ps1`。

结合已核对的唯一调用路径，本次入口没有进入编译或 Writer 执行阶段：HOST 只调用一次被拒绝的 Guest 脚本，而编译器和候选的启动语句均在该脚本内。这是**错误记录与源码顺序共同支持的判断**，不是 Guest 返回的遥测结果；没有生成 GuestResult、构建退出码或候选退出码。具体有效策略及来源没有被本次入口采集，不能进一步断言来自 LocalMachine、CurrentUser 或组策略。

| 项目 | 本次结果 |
|---|---|
| HOST 与 Guest 前置身份、隔离、Probe 哈希 | 通过 |
| Guest 操作任务 | 父、子任务均 Failed；入口脚本加载被执行策略拒绝 |
| 编译 / Writer 启动阶段 | 按错误及调用顺序判断未进入；无 Guest 自报字段 |
| 有效 Probe 记录 | **0/30** |
| 过滤器回读、动态关闭、独立六键恢复 | 未取得运行证据 |
| 精确父进程救援 | 无法验证：本次 `run-identity.json` 不存在 |
| 应急处理 | 按已批准规则关闭准确 VM |
| 最终 VM 状态 | **Off，0 网卡**；原 VM 仍 Off，磁盘与检查点匹配 |
| 自动重试 / 关机后重启 / 检查点恢复 | 均未执行 |
| 生产结论 | **NO_GO** |

救援文件缺失与入口加载失败一致，但**不能单独用文件缺失证明未执行**。HOST 在提交 Guest 任务前即保守设置 `RescueRequired=true`，只有绑定正确的 Guest 结果可以清除；因此入口加载失败后仍触发应急关机，与上述执行阶段判断不矛盾。应急关闭不等于动态 WFP 恢复通过。

[首次授权操作](A750P0-V3-FIRST-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)未保存具体任务原因，其实际调用次数、构建结果及候选启动状态仍为 UNKNOWN。本次原因不能倒推首次原因。

## 已记录时间线

以下均为 2026-11-04 日本时间（UTC+09:00）；原始 JSON 使用 UTC。

| JST | 事件 |
|---|---|
| 15:30:25 | 启动前清单确认指定 VM Off、0 网卡及准确磁盘/检查点 |
| 15:31:46 | 用户释放内存并明确继续后，单次启动器开始 |
| 15:31:54 | 指定 VM 从 Off 启动为 Running |
| 15:32:10 | HOST 前置核验通过 |
| 15:32:29 | Guest 身份、零物理网卡、时区、两个 Probe 哈希通过 |
| 15:32:33 | 保存 Guest 任务失败及入口执行策略拒绝原因 |
| 15:32:35 | 保存救援任务失败及运行身份文件缺失原因 |
| 15:32:36 | 应急关闭后确认 VM Off、0 网卡，启动器结束 |
| 15:34:31 | 独立只读复核仍为 Off、0 网卡，VHD 未附加；无重启或重试 |

本次不需要为了取证重新启动或挂载 Guest 磁盘，保留的 HOST 诊断已经指明阻断阶段。

## 授权包与本地原始记录

本次使用仓库 `11dcbed40a4ac42f05094b6249e0e2686fee8c57` 对应的诊断修复包；原包及已启用副本保持原样。

- nonce：`fb9b9713e5eb47c1884408f6d67b98c2`。
- 原始关闭提案包索引 SHA-256：`2812E3ACD15842D750CF28CE5763FDA59ABED64265DCCA7061170B3EA1D10D06`。
- 本次启用包索引 SHA-256：`B54D62E1C2893B0B0C96CDC78F83A6A3F921492B815B30641D97C19088CFAEA9`，3,478 bytes。
- 本次批准 scope：`23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56`。
- 21 个 payload 文件大小及 SHA 全部匹配；与原源码差异恰为 HOST 两道授权门、Guest 一道授权门的批准替换。
- 本次 HOST 副本 SHA：`4CFACCA728A97C00222C1B4620112179282329BB270E0E57D6D20197D32FAA52`，34,166 bytes。
- 本次 Guest 副本 SHA：`F06DDB20F5D941A2984BC89846A64738EA87729497FB1EB7B8FEC527C70D9255`，35,804 bytes。

原始记录仅保存在本机，未上传凭据或完整私有日志：

- `C:\CDKTemp\CNG-V3-Operation-fb9b9713e5eb47c1884408f6d67b98c2`：授权、启动、已消耗标记和最终只读状态。
- `D:\VSBT22\CNG-A750P0-V3-Runtime-fb9b9713e5eb47c1884408f6d67b98c2`：HOST 结果、Guest 操作任务及精确救援任务诊断。

| 文件 | Bytes | SHA-256 |
|---|---:|---|
| `host-result.json` | 2,529 | `C025F76C52899A28BE4D8CAA709D9E2CBA70F5BC1B2924A8C37AFB1DF23BA832` |
| `guest-operation-job-diagnostic.json` | 2,450 | `0B88275D5C63D65A051F4AFBD648FB91B74F9E71ADA52EA444967A2F50BAAD19` |
| `exact-parent-rescue-job-diagnostic.json` | 2,304 | `300DD423BA09CA88FF858038766E86181F5B7991DF7F6BC406E54F3F832A6493` |
| HOST `approval-receipt.json` | 1,169 | `BB845768C30C22ADD80E1A2B9F90787F5AA0B37510AE509D6FD7FE7A9159B6E3` |
| `vm-start-result.json` | 264 | `60EB5FC6E7E2AAEDFC2729C00A74AAC31E3ABB0934C508CF4EC3AC2D6A0A5BEB` |
| `launch-finished.json` | 207 | `BEF42F49E5DF28C4F42905C05FE98D232BB773E1F671E64587D00D14988C5465` |

## 针对本次阻断的源码修复

修复只进入**新的待批准提案**，不改变已消耗的启用包，也不触发重试：

1. HOST 将独立、完整的 Guest 调用脚本块送入现有单次远程作业，避免依赖 HOST 函数在 Guest 中存在。
2. 加载前拒绝 UNC/device、非规范路径及 reparse 祖先，核对准确 nonce 目录、固定脚本路径和批准的 Guest 脚本哈希，打开只读共享句柄防止加载期间脚本被修改或删除。
3. 读取 MachinePolicy 和 UserPolicy；任一配置即拒绝，不尝试覆盖组策略。
4. 只在当前 Guest 操作进程内暂设 `Process/Bypass`，核验有效值后调用一次批准脚本。没有 CurrentUser、LocalMachine 或持久配置写入。
5. 在 finally 中恢复原 Process 策略及环境值，并核验 Process 和有效策略。恢复完成前不释放成功结果；原始失败、策略恢复失败及文件锁清理失败独立保留；组合消息分别限长，避免 HOST 的 2,048 字符诊断上限挤掉清理失败。

Microsoft 文档说明 Process 策略保存在当前进程环境中，组策略优先级更高；本修复范围以此为依据，不把 Process 误写成独立 runspace 设置。[PowerShell 执行策略说明](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-7.5)、[Windows PowerShell 5.1 Set-ExecutionPolicy](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/set-executionpolicy?view=powershell-5.1)。

新的 `operation_protocol.guest_script_execution_policy` 明确 Process 范围、单次调用、组策略拒绝、恢复核验及禁止持久修改。范围变化生成了新的身份，**不沿用已批准的旧 scope**：

- 新提案 JSON SHA-256：`366F4BA993C52383F92E4160048540B9D3ADD05B2A7F5891419309A7B7EB03ED`。
- 新关闭提案包索引 SHA-256：`82473EA4D6338823500A68DD3BDFB2F01FF1C8A03CE292F8EB6A1B3689D46ED9`，21 个源码 payload 加索引，无 EXE。
- 新规范化 scope SHA-256：`4E69B30B597ACDFCFAE65D6911E640C9A3BBF69C0946C6E7F9DC7659ECC02ADD`。
- V3 候选及 17 个 C++ 构建输入未改变；候选 SHA 仍为 `B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA`，共享 manifest SHA 仍为 `8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79`。

当前仓库运行、启用及应急门禁仍为 `NOT_GRANTED`。此前单次批准已经消耗；新的实际 Guest 操作需要新的明确决定。完整 30 次实验、过滤恢复、PID 归因、地址不匹配覆盖、硬期限和生产保护均未因此获得验收。

## 修复验证

本地 Windows PowerShell 5.1 已通过原 13 项作业诊断检查、新 17 项构造策略检查及 5 项真实惰性子进程检查。后者使用同一生产调用脚本块，复现 Restricted 直接加载拒绝，再验证一次成功调用、异常恢复、Undefined/环境值精确恢复及持久/托管作用域不变。源码包校验 6 项通过，48 个工作流的人工触发约束通过。

[CI #93](https://github.com/KleeCat/claude-network-guard/actions/runs/41787324058) 在 `38224488f616ae60fe227839d2bf1803bf132de3` 上五个作业全部成功：

- Ubuntu **477 项 Python 检查**（353 + 124）；48 个工作流的人工触发约束和关闭授权门检查通过。
- Windows Python 两组 **62 + 89** 项通过，无跳过。
- Windows PowerShell **5.1 和 7** 各自通过：原 13 项作业诊断检查、新 17 项构造策略检查、5 项真实惰性子进程检查、40 项 Guest 纯检查和 6 项源码包检查。
- 双版本检查结束后输出 `V3_RUNTIME_DRIVERS_TESTED_WITH_ALL_RUNTIME_GATES_CLOSED=True`。云端关闭源码包索引与本机同为 `82473EA4D6338823500A68DD3BDFB2F01FF1C8A03CE292F8EB6A1B3689D46ED9`。
- 既有 **728 项 C++ 合成用例**（481 + 57 + 73 + 117）和 **13 项无 WFP 的真实 Windows 进程场景**（4 + 9）通过。Python 驱动与 C++ 检查有重叠，不能相加为独立测试总数。
- V1/V2/V3 默认只读编译、观察器导入/清单检查通过。既已批准的完整 Writer 对象编译及独立链接/PE/导入审核通过，临时对象和链接目录均已删除，Writer 未执行或上传。

| CI 作业 | Job ID | 结果 |
|---|---:|---|
| 静态范围与授权守卫 | 126432342714 | SUCCESS |
| Windows 双版本入口检查及默认只读编译 | 126432478115 | SUCCESS |
| 无 WFP 进程夹具及共享 C++ 用例 | 126432478143 | SUCCESS |
| Writer 仅对象审核 | 126432478127 | SUCCESS，临时副本及对象已删除 |
| Writer 仅链接审核 | 126432478246 | SUCCESS，临时目录已删除 |

本次 CI 对象审核产物 SHA 为 `12BBF0A5C90859A254E47A7C9DC523F9FDB2AC3819746FBF6791388EA0A97FA7`（1,607,046 bytes）；独立链接审核对象 SHA 为 `8F6D75F8B18F00DE60A48C8A077A41E583D2F4C5365F717698E14389DA9812F1`（1,607,042 bytes），EXE SHA 为 `DAEFCBFE3A29B76E6CB165BA863F387774DE642FDC4DAC25D57397EF93B1CC54`（532,992 bytes）。这些身份只对应已经删除的云端静态审核产物，不是 Guest 运行制品。

新增真实策略测试只在独立本地子进程运行临时惰性脚本，验证后恢复该子进程策略并删除自有文本；没有访问真实 VM、运行 Guest 实验入口或执行 Writer。CI 的通过证明修复的受测行为，不证明它已在实际 PowerShell Direct Guest 中运行，也不证明 30 次真实 WFP 行为或动态恢复。
