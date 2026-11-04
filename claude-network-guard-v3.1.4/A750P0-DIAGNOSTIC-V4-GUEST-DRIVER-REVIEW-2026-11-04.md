# Diagnostic V4 的独立 Guest 两阶段入口

`wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1` 默认不选择操作。它不设置审计策略，不访问 VM 管理接口。HOST 在外层核对准确 VM 隔离、保存返回值及原文、审核构建导入，并负责必要的准确 VM 应急关闭。构建和执行是两个独立调用，不自动从构建转入实验，也不自动重试。

## 输入

固定上传目录为 `%LOCALAPPDATA%\CNG-A750P0-Diagnostic-V4-Package-<BuildNonce>`，包含 `request.json`、十二份固定源码/头文件、实际 Guest AppID 生成的 `a750p0_diagnostic_guest_bindings.hpp`，以及目录根部的 `A750P0-DIAGNOSTIC-GUEST-BUILD.ps1`。源码名、顺序、长度和 SHA 必须与 `Get-V4SourcePins` 完全一致。新的 Guest 入口可由外层保存在已固定 SHA 的位置。

请求结构：

```text
Schema: CNG_A750P0_DIAGNOSTIC_V4_GUEST_REQUEST_V1
BuildNonce: 32 位小写十六进制独立构建 nonce
ApprovalReference: 持续授权引用
Sources: Get-V4SourcePins 的十二个有序 {Name, Bytes, Sha256} 记录
Bindings: {Bytes, Sha256}
Tools: 三个有序 Target、NonTarget、Endpoint 记录
  每项: {Role, Path, Bytes, Sha256}
  前两项另含: {AppIdBytes, AppIdSha256}
```

工具必须位于同一个已经审核的 `%LOCALAPPDATA%\CNG-A750P0-Diagnostic-Preparation-<nonce>\build`，文件名固定。AppID 数据必须由准确 Guest 的只读 API 获取并经独立绑定 reviewer 生成，不能用云端夹具或路径推算替代。该入口只复核这些已审核记录与文件；实际候选会再次核对绑定的 AppID。

原始 `request.json` 的 SHA 是独立调用参数。入口从 SHA `286D3C70DA703BDE49A8B4AF639C34E545F06AD2220C4D8CF8D39B73A2E6C8C2` 的构建库中只导入十二个命名函数 AST，不执行库入口。固定工具链为 MSVC `14.44.35207`、SDK `10.0.26100.0`。

## 构建及执行

```powershell
& $PinnedDriver -Mode BuildOnly -RequestRoot $ExactPackageRoot `
  -ExpectedRequestSha256 $RawRequestSha256
```

构建输出目录为 `%LOCALAPPDATA%\CNG-A750P0-Diagnostic-V4-Build-<BuildNonce>`。挂起的原生入口先赋予自有 KILL_ON_JOB_CLOSE Job，再恢复；继续使用严格编译、三项显式 Writer 宏、固定链接参数（包括 SDK GUID 定义所需的 `Uuid.lib`）及 180 秒预算。返回 EXE/OBJ 身份、PE 基本检查、imports/同 Guest Winsock exports 原文、工具链及依赖身份，不导出 Writer 二进制。BuildOnly 不运行任何诊断工具。

HOST 必须完成真实构建的 imports 审核之后，才使用准确的 EXE SHA 和持久化构建结果 SHA 调用：

```powershell
& $PinnedDriver -Mode Execute -RequestRoot $ExactPackageRoot `
  -ExpectedRequestSha256 $RawRequestSha256 -ExecutionNonce $FreshExecutionNonce `
  -ExpectedExeSha256 $ReviewedExeSha256 `
  -ExpectedBuildResultSha256 $BuildReturn.ResultFileIdentity.Sha256
```

`ResultFileIdentity` 是结果文件写完后计算、仅补入外层返回值的身份；文件内部的这一字段为 null，不声称对自身哈希。执行前，入口复核持久化构建结果、EXE、原包及构建副本源码、绑定和三工具，并持有只读锁。执行目录使用独立 nonce，既有目录或保留号不能重试。准确 Guest 必须是 `DESKTOP-PKUS0NG`、build 26300、管理员、Microsoft Hyper-V 虚拟机、物理 NIC 为零、China Standard Time。

执行通过同一自有 Job 的固定 cmd 包装，子环境提供 `CNG_VM_LAB`，固定确认文件重定向至候选 stdin；候选完整进程树在外层 Job 内开始执行。180 秒超时后仅终止确切 Job。入口不按 PID 或映像名搜索并终止其他进程。

## 返回值和证据

候选 stdout、stderr 各最多保留 1 MiB，总计 2 MiB；构建的四份固定文本各最多 256 KiB，总计 1 MiB。原文返回 Base64、长度和 SHA。短读、长度变化或 I/O 错误会保留已经读取的受界前缀，并设置 Partial/Error；超限明确 Truncated。失败原文在结果判断和返回之前保存，不因候选 exit 2 或清理失败消失。

exit 3 分类为 `BEHAVIOR_MATCHED_INCONCLUSIVE`，exit 2 分类为 `DIAGNOSTIC_FAILED_CONTAINED`。只有确切 Job 或其回收未能确认时才设置 `RequiresExactVmEmergencyOff`；HOST 仍需独立审核候选的六键恢复、端点及监听证据。任何分类都不等于生产防护、独立归因或硬期限证明。

Windows PowerShell 5.1 的 **186** 项纯检查通过，涵盖请求拒绝、源码和绑定限制、PE 格式、固定命令、400000 字节原文保留、合成短读/增长/I/O 错误、完整 mock 构建/执行、exit 2/3、清理失败和原文共存、错误构建/EXE SHA、nonce 复用及构建副本变更。测试没有初始化 NativeJob、运行编译器或诊断工具、访问 VM 或修改审计/WFP。
