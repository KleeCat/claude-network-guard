# V4 部分阶段原始事件窗口

前三次 V4 实际运行在 Active 阶段提前失败，完整窗口要求 completed 且十项齐全，事件读取因而被跳过。为避免行为或协议失败同时丢失可用的原始分类证据，新增独立 PartialActiveEventWindow；完整窗口仍优先使用。

部分窗口必须来自 Active 阶段已验证的稳定进程交付，worker 停止且 Job 为空，没有交付、监督、捕获或清理错误。它只接受 1～10 条从 invocation 10 开始的连续记录，每条输出完整、PID 与创建时间有效、开始时间不早于创建时间、结束时间不早于开始时间，记录间时间严格递增，精确 PID＋创建时间身份不重复。总窗口必须为正且不超过 60 秒。协议解析失败及行为不符可以保留原始观察窗口；超时、部分输出、截断和进程主错不能进入窗口。

V4 打印窗口的 mode、count、valid 和准确 FILETIME 起止值，再通过原 action 4 读取现存事件。没有新增选项、审计、采集或策略写入。原四项相关器仍重新使用完整 ActiveEventWindow；部分阶段即使读取成功也保持 Unavailable，不能推导 metadata 匹配、PID 归因、完整 filter 覆盖或生产授权。所有生产结论继续 NO_GO。

本地验证完成：

- GCC C++17 的 `-Wall -Wextra -Wpedantic -Werror -O2` 诊断核心：17,147 checks 通过。
- 同一诊断核心的 ASan＋UBSan、泄漏检查和错误即停：17,147 checks 通过。
- 旧事件相关器严格 GCC：117 cases 通过；新构造用例明确拒绝让部分阶段进入完整相关器。
- 六个相关 Python 模块：149 tests 通过，包含准确源码闭包与 COFF、PE、导入和栈帧审核的负面构造检查。
- Windows PowerShell 5.1 的 V4 Guest 纯检查：191 项通过，无 native 镜像或 VM 执行。
- 独立只读源码复核及 `git diff --check` 通过。

上述构造测试均不执行真实网络或 WFP；测试层存在重叠，不能相加成独立总数。CI #109 只覆盖之前的 8aac8cc，不能用其成功结论覆盖此次修改。

当前源码身份：

| 文件或绑定 | 字节 | SHA-256 |
|---|---:|---|
| a750p0_diagnostic_experiment.hpp | 15,301 | 442A1859A96500685529E18862D00F1CE5A8C64C347EED1478BEB3AB6C2989F7 |
| a750p0_diagnostic_experiment_test.cpp | 35,761 | 5675EA4FB8E32C4EA50DC154E1D9E6F75A9AFC27B18283B92FDF92182656D7CB |
| wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp | 99,167 | 0BFAE814D5C279ACF79B7B9E5F76C4A69B2A68FDB3ECFEE7201EED2282F175FB |
| 12 文件 V4 source manifest canonical hash | — | 7467E216B1A62BC49D11C202EB49129142F3B6C04DDD342C4F6AB820D3766A8F |

基于新的三个工具构建 4ec180273cbd475c941a2d8c36026d93，准确 Guest 只读查询成功返回两个新 AppID，随后生成新的 bindings。另建 V4 build nonce ac2994c7acc846569ae9dd6f42288dd5 和单独的 16 文件输入包，保持历史输入及失败证据不变。request SHA-256 为 4CC24A1B1B213B2D56B474A370978AB2EAB64B714235521EACC2F6B100994A63，bindings SHA-256 为 FE411DFAB4A1EE96B4E6A45AA3B391D6DB4E2E2B39394E3B72F20C66E7E89094。构建、准确产物静态审核及后续实际执行须分别报告，不能以准备完成代替运行结果。
