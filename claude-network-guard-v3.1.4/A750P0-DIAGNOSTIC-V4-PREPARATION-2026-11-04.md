# 独立 Diagnostic V4 准备与准确 Guest 绑定

用户持续授权必要构建、诊断、实跑及修复；无需重复审批。生产仍为 NO_GO。旧 V3 候选、旧 Probe 和严格 oracle 不修改。

V4 是独立诊断入口，使用 Probe V2 的分阶段错误、原始记录、实际 PID/创建时间及 ALL-state 端点快照。失败行计数后仍保留 partial 原文与进程证据；active 失败后继续动态会话关闭和独立六键检查。main 在行为失败后仍停止 listener，并通过独立受监督进程观察四张端点表。超时 10060 不得作为阻断成功。返回 3 只表示行为矩阵匹配，归因、监听身份、硬期限及生产授权继续为 false。

准确源码：`wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp`，SHA-256 `DC3D2BA237E5851A8B33C767D4F8777A4021D02F0472A896CBF8E13E4B9CDF75`。递归闭包为 12 文件，共 219853 字节；manifest SHA-256 `C2A317D54DA4495062882D2E39B75223C2B6A659F2D1C03F5B21606580156662`。

## 云端编译审查

人工工作流第七作业 `windows-diagnostic-v4-compile-review` 在独占暂存目录内使用两份相同源码。默认只读目录物理上没有 bindings；writer 目录只注入显式 FABRICATED 的构造 header，SHA-256 `924FD09102D3FB450343E97C824C0D0DAE6C7804F2EE65EE5CAF9D979873EE2F`，1020 字节。它不是实际 Guest 身份，不可用于激活。

两个模式使用 MSVC `/W4 /WX /O2 /MD /EHsc /std:c++17` 编译，再按 console AMD64、ASLR/NX/高熵及 manifest 保护链接，检查 COFF、PE、导入和同 runner Winsock 导出。两个输出均不执行、不上传，最后仅删除该 run 所属目录。只读模式额外拒绝 WFP、socket、进程、Job 和 registry 等实验导入。

29 项新纯检查通过；连同 V3 编译、链接及 workflow 检查为 71 项。本节尚未记录一次真正的 V4 云端编译成功；应以之后的具体 CI 结果为准。

## 准确 Guest AppID

`a750p0_diagnostic_guest_bindings_review.py` 每次请求及生成 header 都重新验证三个实际 Guest COFF 后再验证三个 PE/import，绑定原始 export manifest、静态审核结果、nonce、精确路径、长度及文件 hash，不接受手写 PASS。Guest 脚本同时锁住两个 probe，核对 owner/SID 和准确离线 Guest，再仅通过 `FwpmGetAppIdFromFileName0` 取 AppID 长度/hash。不得从路径或云端制品猜测 AppID，不返回 AppID blob，不打开 WFP engine、不修改 WFP/audit、不运行工具。

新增 Python 检查 17 项、WinPS 5.1 纯 fixture 56 项通过；连同完整静态 reviewer 回归为 102 项 Python 检查。此时准确 Guest 三工具尚未全部构建成功，未产生实际 AppID 或真实 bindings header。后续独立 BuildOnly 和 Execute 必须使用真实结果，并分别留存。

## CI #103 的首个结果

[CI #103](https://github.com/KleeCat/claude-network-guard/actions/runs/41805473250) 其余六作业通过，第七 V4 作业在 Windows 纯 fixture 中失败：测试按 LF 字符串比较实际 CRLF 输出，尚未调用 MSVC。仅对该测试的比较统一换行，不改原始制品或导入审核内容；等待后续 CI 的实际编译结果。该 run 的 owned cleanup 成功。

[CI #104](https://github.com/KleeCat/claude-network-guard/actions/runs/41806314358) 的其余六作业通过，V4 两模式均通过严格对象编译；Writer 链接以六个 SDK GUID 的 LNK2019 失败，尚未执行 PE/import 后检。新 V4 链接命令显式加入 `Uuid.lib`，不修改候选源码或 GUID 值，等待后续结果。该 run owned cleanup 成功；未执行两个 V4 输出。
