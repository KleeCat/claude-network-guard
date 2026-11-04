# 独立 Probe 与端点诊断源码：编译验证及下一步 Guest 构建范围

第三次实际实验在目标 UDP 的 `10060` 超时处失败，监听进程退出后端点全释放也未通过。旧 Probe 没有 connect/send/recv 阶段证据，旧 listener 输出没有残留行详情，现有文本不能回答这两项根因。详见[第三次结果](A750P0-V3-THIRD-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。

本轮已准备两套独立版本协议及源码，**尚未运行诊断 Probe 或真实端点查询，尚未在 Guest 构建，也未重跑 WFP 实验**。旧 V3、两个现有 Probe、共享 C++ manifest、已批准运行包和原始行为 oracle 均未修改。这些诊断输出不被旧三/四行协议或 V3 reviewer 接受。

## 两套诊断具体保留什么

`CNG-LabProbe-Diagnostic-V2.cpp` 同源构建 TARGET 与 NONTARGET。它在 Winsock 启动前仅接受原来的五个准确 tuple：TCP4 7898/7899、UDP4 7898、TCP6 7898、UDP6 7898；地址只允许 `127.0.0.1` 和 `::1`。没有 DNS、外网或新端点。

其 V2 协议固定 20 行、最多 4096 字节，保留 13 个阶段：启动、socket、IPv6-only、接收超时选项、非阻塞选项、connect、等待可写、SO_ERROR、本地 tuple、send、recv、关闭、Winsock 清理。每阶段有是否执行、原始返回、即时 WSA error 和耗时；SOCKET 原始位另存。WSAStartup 直接返回、WSA last error、SO_ERROR 值、select 超时均有明确来源，不混用旧错误码。

短写、ACK 不匹配与 WSA 错误分别表示；本地 tuple、关闭和 Winsock 清理失败不被传输成功覆盖。10060 仍是失败，不匹配预期 access-denied。即使 10013 行为一致，也不宣称 WFP/filter/PID 归因。独立审查发现成功连接仍可携带本地端口 0，现已修正：直接或异步 connect 成功后，本地名称查询成功就必须有非零端口；未绑定的早期失败仍能明确保留 wildcard/0。

`CNG-EndpointSnapshot-Diagnostic-V1.cpp` 只读查询四张 IP Helper 表，不创建 socket，不访问 WFP、审计、注册表或进程控制 API。只有准确的 `--snapshot [expected-pid]` 参数才查询；无参数或非法参数直接拒绝。

其 V1 协议保留五端点 exact/wildcard 计数，以及每条匹配行的 family、protocol、local/remote 地址、scope、端口、TCP state、owner PID 和冲突原因。四表分别保留调用、API error、shape error、缓冲区及行计数。保留 ALL TCP 状态，包括 closing、TIME_WAIT、DELETE_TCB；不通过忽略这些状态或允许地址复用来放宽释放条件。

每表最多 4 MiB、最多四次数据读取；匹配明细最多 64 行，超限仍继续计数并明确 truncated，不能报告完整或已释放。四张表是顺序查询，输出 `atomic=0`，不声称跨表原子快照。工具 exit 0 **只表示捕获完整**；端点是否释放由独立的 `released` 字段表示。

## 源码身份及关闭提案包

[诊断源码审核 JSON](a750p0_diagnostic_source_review.json)逐一绑定九份 C++ 源码/头文件，保留 Guest 构建、VM 启动、工具执行和 WFP 运行的 `NOT_GRANTED` 状态，未来二进制身份为空，没有虚构已观察数据。

- 审核 JSON 原始 SHA-256：`94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A`。
- 关闭源码包索引 SHA-256：`013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17`。
- 包含九份 C++ 文件、审核 JSON 和索引，共 11 个文本文件，无 EXE、OBJ、DLL 或 Writer 源码。
- 本机目录：`C:\CDKTemp\CNG-A750P0-Diagnostic-Source-Proposal-20261104-v4`。

较早 `…20261104`、`…20261104-v2` 和 `…20261104-v3` 包是中间草稿，保留原样但已被此 `-v4` 包替代，不能用于后续操作。任何 MSVC 修正都会产生新的源码身份和新的包索引；本页在最后验证后记录最终值。

[源码审核工具](a750p0_diagnostic_source_review.py)只校验和复制本机文本。它拒绝未绑定的 include、文件增删/篡改、symlink/reparse/junction、授权字段改变、额外二进制和覆盖既有目录，没有启用 Guest 或运行工具的命令。

```powershell
python -B .\a750p0_diagnostic_source_review.py check
python -B .\a750p0_diagnostic_source_review.py verify-bundle C:\CDKTemp\CNG-A750P0-Diagnostic-Source-Proposal-20261104-v4 --expected-sha256 013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17
```

## 本轮完成的验证

- 修正本地端口规则后，GCC C++17 严格警告编译通过，Probe 协议 **2839 项纯构造检查**通过。包括五端点成功、异步 TCP、本地关联后的 UDP send/recv 失败拒绝 port 0；早期未绑定失败仍可保留。没有调用 Windows 或网络 API。
- 端点 portable core **154 项纯构造检查**通过，覆盖所有 TCP 状态、wildcard/PID/scope/非法结构、容量、计数、完整与释放判定。
- Windows SDK 假查询夹具注入同一个 `ReadTable` 模板，覆盖四种 MIB 行、错误/重试/长度/容量和异常；真实 MSVC 编译及 **29 项假查询检查**已在 CI #100 通过。运行前全部通过 PE 导入审核；fixture 不允许导入真实 IP Helper 或 Winsock，审核未放宽。
- 新增 **62 项 Python**（28 项源码/导入/工作流，34 项应用 COFF） 源码、范围、文件、包、导入、所有权、reparse 和工作流边界检查通过。
- 新增人工触发的 `windows-diagnostic-tools-compile-only` 作业：MSVC `/W4 /WX` 构建三个实际工具，仅检查 PE/导入；先对全部导入审核，再只运行三个纯数据/假查询 fixture；最后删除自有临时目录，不发布工具二进制。实际工具不执行、不访问 Guest，也不修改 WFP 或审计。

[CI #95](https://github.com/KleeCat/claude-network-guard/actions/runs/41793658839) 中两个诊断 Probe 的 MSVC 编译已通过，随后端点工具因缺失 IPv6 SDK 类型声明未通过；未运行实际工具，失败后的自有临时目录已删除。现已补上 `ws2tcpip.h`，重新绑定九源文件审核；没有放宽编译或导入条件。[CI #96](https://github.com/KleeCat/claude-network-guard/actions/runs/41794170108) 三个实际工具均已编译，但假查询 fixture 的重试期望值触发有符号／无符号比较警告，`/W4 /WX` 因此拒绝继续；PE/导入审核及三个 fixture 执行均未开始，自有目录清理成功。现将期望错误码明确为无符号类型，更新审核及 `-v4` 包；最终复验及实际 fixture 计数见下述 CI #100。

[CI #97](https://github.com/KleeCat/claude-network-guard/actions/runs/41794527783) 的全部诊断工具及夹具严格编译通过，随后静态导入审核以 `DIAGNOSTIC_FORBIDDEN_IMPORT` 拒绝；三个夹具均未执行，自有目录已删除。原错误未给出具体符号，现补充受界的 EXE 名及被拒绝符号诊断，并增加回归检查；拒绝规则仍保持生效。

[CI #98](https://github.com/KleeCat/claude-network-guard/actions/runs/41794824592) 保留了准确的拒绝符号：`probe-target.exe:TerminateProcess`；全部构建通过，夹具未执行，清理通过。新增应用 COFF 符号审核，独立拒绝应用对象中的进程控制、WFP、审计、注册表及外网引用；只有对应应用对象通过后，最终 PE 才允许来自 Kernel32/KernelBase 的这一项链接依赖。其他被禁导入不例外，Winsock/IP Helper 必需项还必须属于准确 DLL。最终 PE 仍有这一项终止导入；应用对象无直接引用及受控链接只能支持“链接引入”，不能定位具体运行库函数或声称最终映像没有该能力。保留编译器默认 `/GS`、NX/ASLR 和严格警告设置，没有为避开依赖关闭保护。本机已通过 34 项 COFF 构造检查及真实 Clang AMD64 COFF 正反例：惰性应用对象通过，直接 `__imp_TerminateProcess` 对象拒绝。实际空节的合法非零原始指针兼容性已修正并回归；临时对象删除，未链接或执行 EXE。相关组合检查共 82 项通过。Windows 对象审核与链接依赖已在后述 CI #100 复验通过。

[CI #99](https://github.com/KleeCat/claude-network-guard/actions/runs/41796233172) 在应用对象的 weak auxiliary 结构审核处拒绝，未放行最终 PE 或执行夹具，自有目录删除。旧解析器只接受弱外部类型 0；现按 [Microsoft COFF 格式](https://learn.microsoft.com/windows/win32/debug/pe-format) 同时接受普通函数类型 `0x20`，保留未知类型、非法辅助记录及直接禁用引用的拒绝，并增加实际对象名和受界辅助字段诊断。后续 CI #100 六作业已通过。

既有 [CI #94](https://github.com/KleeCat/claude-network-guard/actions/runs/41791056639) 只证明此前日志留存修复及旧有检查，不代表本页诊断源码已经通过 Windows 验证。

## CI #100 最终复验及静态产物身份

[CI #100](https://github.com/KleeCat/claude-network-guard/actions/runs/41796598121) 在 `d0a13104de4c68d0652b48a1fa7ec9d6fa3fb630` 上六个作业全部 **SUCCESS**。之后仅补充本文和 README 的结果记录，没有修改已验证的源码或源码包。

| 作业 | Job ID | 结果 |
| --- | ---: | --- |
| 静态范围与授权守卫 | 126462063681 | 353 + 128 + 62 = **543 项 Python**通过，48 个工作流守卫通过 |
| Windows 双版本入口与默认只读编译 | 126462238399 | 两组 Python 62 + 93，无跳过；PowerShell 5.1/7 全部通过 |
| 共享 C++ 与无 WFP 进程夹具 | 126462238323 | 既有 **728 项构造检查**及 **13 个真实进程场景**通过 |
| 独立诊断工具仅编译及纯夹具 | 126462238335 | 7 份应用 COFF、6 份 PE/导入通过；只执行下列 3 个纯夹具 |
| Writer 仅对象审核 | 126462238455 | 严格编译通过，自有临时对象及副本删除 |
| Writer 仅链接审核 | 126462238396 | 编译/链接/PE/导入通过，自有目录删除，无执行或上传 |

新增诊断夹具实际输出：`A750P0_PROBE_DIAGNOSTICS_V2_SYNTHETIC_CHECKS=2839`、`A750P0_ENDPOINT_SNAPSHOT_V1_CONSTRUCTED_CASES=154`、`A750P0_ENDPOINT_SNAPSHOT_V1_NATIVE_FAKE_CASES=29`。Windows 诊断 Python 62 项同时通过。纯构造及假查询不访问真实网络或端点表。

七个实际应用对象均通过符号审核，包含 329–1308 个节的大型 MSVC COMDAT 对象；随后六份 PE 的架构、NX/ASLR 与导入通过。只有 `probe-core.exe`、`endpoint-core.exe`、`endpoint-adapter-core.exe` 执行，三个实际诊断工具未执行。作业记录 `DIAGNOSTIC_REAL_TOOLS_EXECUTED=False`、`DIAGNOSTIC_GUEST_ACCESSED=False`、`DIAGNOSTIC_WFP_OR_AUDIT_CHANGED=False` 及 `DIAGNOSTIC_OWNED_TEMPORARY_TREE_REMOVED=True`。

| 本次云端临时工具 | 字节数 | SHA-256 |
| --- | ---: | --- |
| `probe-target.exe` | 39,936 | `F0EDA1B1CED49149129189728330A6F71ED9E23D3A897B5315B6AA8DD5567937` |
| `probe-nontarget.exe` | 39,936 | `CBEE7C6F5EA0BA8FD83A12FDB0AFB68E2DD0DAF692ABB798346E3A6D21F50F9E` |
| `endpoint-snapshot.exe` | 40,448 | `67F868A35F4CA19152B3CBE85CE82F60ED2F6C6FF7D40B230875FB5CEFA46418` |

这些 EXE、全部 OBJ 和诊断暂存目录均已删除，未上传二进制。它们是云端静态产物，不能代替未来准确 Guest 中新构建的文件路径和 SHA；上面的关闭源码包仍无 EXE。

PowerShell 5.1 和 7 各自通过新增 Guest 原始捕获 16、Dispose 故障 6、HOST 校验落盘 38 项，以及既有 Guest 40、作业诊断 13、构造策略 17、真实惰性策略 5、包校验 6 项；云端重新生成的关闭运行包索引仍为 `33497A4CFEEDC48FC9EDA374070B17E898DB8D0C0664C3208A6C9D60723D53A4`。不同测试层有重叠，不将其相加为独立测试总数。

独立只读审查未发现对象/EXE 错配、无对象审核仍放行终止导入、其他禁止项失效或真实工具执行路径。另一次审查核对九源绑定、查询边界、归属清理及额外导入拒绝，未发现实质问题。

## 下一步需单独批准的范围：只在 Guest 构建并记录身份

新 Probe 改变二进制身份和输出协议。下一次 WFP 实验必须先有在准确 Guest 内构建的新文件路径、EXE SHA 及重新审核的候选/scope；不能把旧 `676d…` 的单次批准用于这些新产物。因此下一步只请求**一次诊断工具的 Guest 构建准备**，暂不请求运行三个工具或重跑 WFP。

具体动作如下：

1. 新鲜核对准确 VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`、Off、网卡总数 0、原唯一磁盘及检查点；原 `CNG-WFP-Lab` 仍 Off。准确 VM 只启动一次，不更改内存、网络或检查点。
2. 经 PowerShell Direct 重新核对 Guest 为 Microsoft Virtual Machine、`DESKTOP-PKUS0NG`、build 26300、物理网卡 0、管理员及时区 `China Standard Time`。
3. 只复制上述新包到本次唯一 nonce 的新目录；校验索引、九源文件及审核 SHA。拒绝已存在目录，不覆盖现有 `CNG-LabProbe.exe`、`CNG-NonTargetProbe.exe`、旧运行包或旧构建产物。
4. 在 `%LOCALAPPDATA%\CNG-A750P0-Diagnostic-Preparation-{nonce}` 建立本次 owner/批准收据并保存编译文本。仅使用现有 MSVC `14.44.35207`、SDK `10.0.26100.0`，清空 CL、_CL_、LINK、_LINK_ 覆盖变量，单次编译下列三个工具。
5. 静态核验 AMD64 应用 COFF 符号、Console PE、NX/ASLR、导入和重新读取的源码哈希。Winsock 序号只对照同一 Guest DLL 的静态导出及前后哈希。将准确路径、长度、EXE/OBJ SHA、工具链身份和受界编译输出返回 HOST 并落盘。
6. 三个新 EXE 留在本次归属目录供未来独立审核，**不执行、不上传二进制、不替换旧 Probe**。没有 listener、UDP/TCP 调用、端点表查询、WFP 写入、事件/审计设置变更或新矩阵运行。
7. 任一步失败立即停止，不自动重编或启动另一操作。结束时正常关闭准确 VM；若无法证明编译树已回收或正常关机失败，仅在本次另行批准的条件下应急关闭准确 VM，不自动重启或恢复检查点。

以下是该批次的固定构建命令。工作目录为新归属目录，源码保持包内相对结构；环境初始化必须同时核对 `%VCToolsVersion%=14.44.35207`、`%WindowsSDKVersion%=10.0.26100.0\`。没有任何一条新 EXE 的执行命令：

```bat
cl /nologo /W4 /WX /EHsc /std:c++17 /O2 /MD /Fo:probe-target.obj /Fe:CNG-LabProbe-Diagnostic-V2.exe wfp_lab\CNG-LabProbe-Diagnostic-V2.cpp Ws2_32.lib /link /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED
cl /nologo /W4 /WX /EHsc /std:c++17 /O2 /MD /DCNG_DIAGNOSTIC_NONTARGET /Fo:probe-nontarget.obj /Fe:CNG-NonTargetProbe-Diagnostic-V2.exe wfp_lab\CNG-LabProbe-Diagnostic-V2.cpp Ws2_32.lib /link /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED
cl /nologo /W4 /WX /EHsc /std:c++17 /O2 /MD /Fo:endpoint-snapshot.obj /Fe:CNG-EndpointSnapshot-Diagnostic-V1.exe wfp_lab\CNG-EndpointSnapshot-Diagnostic-V1.cpp Iphlpapi.lib /link /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED
```

源码/静态验证不授予 VM 启动、Guest 构建或工具运行权限。本次第三次实跑授权已消费；按照用户“不自动重跑”及原范围中“不自动重启”的限制，尚未执行本节操作。待这一步获得新的明确批准并完成后，才有足够的新产物身份准备后续诊断实验的完整候选与 scope。A732 保持 `NOT_GRANTED`，生产 **NO_GO**。
