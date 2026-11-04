# 独立 Diagnostic V4 首次实际执行：栈溢出，已收容

持续授权下的准确执行 nonce 为 `9784bc661b1446468eb2e35635e11d28`。本次构建 nonce `988b0648a84c4938be99e928662ecaf9` 的准确 EXE 已在 Guest 构建并通过独立 COFF、PE 和导入检查，SHA-256 `05C8B6C47E1CB32A2BC42E326C110E5A9A0FFA447012CBB56EA79DC5DF587413`。此前 [CI #107](https://github.com/KleeCat/claude-network-guard/actions/runs/41809861298) 在 `d306182c1050a1166fea3e061fe3ef5cc236e56c` 的七作业全部成功。

## 实际返回与清理

Guest 已启动准确 EXE，PID 4908，创建 FILETIME `134382594279418436`。进程退出码 `-1073741571`，无符号表示为 `0xC00000FD`（栈溢出）。分类为 `UNEXPECTED_EXIT_CONTAINED`，不能报告诊断矩阵匹配或正常的诊断失败退出 2。

stdout 为 526 字节，SHA-256 `49BD1352EDA8A7689B82CB4957821DD48378BA5DA8986F90C4C872410E7D58C4`；stderr 为 0 字节，SHA-256 `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`。两份原文均完整回传并在 HOST 校验落盘，`RawTextEvidence.Complete=true`。stdout 记录两个 Probe hash 校验及确认提示，**没有任何 PHASE、PROBE、ENDPOINT 或六键恢复输出**。不能从它判断新的 UDP 失败阶段、过滤器是否写入、端点是否释放或三阶段调用次数；不得把缺少行当作成功。

自有进程树 containment 已确认，`TimedOut=false`、`ContainmentVerified=true`，Guest 前后身份/零网卡守卫通过，Guest 与外层 cleanup errors 均为空。外层保留 `V4_EXECUTION_UNEXPECTED_DISPOSITION`，随后正常关闭准确 VM，`EmergencyVmOff=false`。最终 VM Off、物理适配器 0、唯一磁盘与检查点均未变，原实验 VM 仍 Off。未自动重试、未恢复检查点，未修改审计策略。

Guest 持久化结果为 6126 字节，SHA-256 `30D1B592F4869BB0D2354FC2277AD4A95BDFFAFE9FE1675C1BFB79024238B403`。私有原文与运行路径留在本机，不提交二进制或凭据。

## 准确产物定位的原因

对本次准确 PE 和应用 COFF 的只读检查发现：PE `SizeOfStackReserve=0x100000`，即 1 MiB。下表是实际 MSVC 函数序言中的固定分配（未计 saved register、返回地址或系统/动态栈消耗）：

| 函数 | 固定分配字节 |
|---|---:|
| wmain | 304864 |
| RunThreePhases | 260064 |
| V4Backend::Preflight | 5280 |
| V4Backend::ObserveEndpointSnapshot | 266416 |
| native::Run<V4Payload> | 174480 |
| native::OwnExe | 65936 |
| native::VerifyImage | 65680 |

前五层已达 1011104 字节，之后调用 OwnExe 即超过 1 MiB；VerifyImage 内也调用 OwnExe。这个准确产物上的调用链足以解释栈溢出，与停止在前置确认之后的原文相符，不依赖把 UDP 超时改判为阻断。

修复仅把 V4 调用者的大初始 payload、返回值与主函数报告移至 RAII 堆对象；C++17 直接构造返回对象，避免经 make_unique 转发先产生大临时。noexcept 方法的分配放在已有 try 内。保留默认 1 MiB 栈、固定证据容量、旧共享监督器、旧 V3/Probe、严格 10013 判据及 ALL-state 端点释放规则。新源码须重新固定身份、编译、检查实际对象的栈帧，再使用新的单次 nonce 运行；本记录不声称这些后续验证已完成。

生产继续 NO_GO；本次没有新的阻断、恢复、PID/filter 归因或硬期限证明。
