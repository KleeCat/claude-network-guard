# A.7.33 — 新的离线 Hyper-V 测试 VM：已由用户本机创建并验收配置

**2026-10-28 JST。用户同意新建一台独立 VM；仅允许该 VM 的创建/离线准备。不授权 WFP writer、创建或连接交换机、修改主机网络、启动原 CNG-WFP-Lab 或使用真实 Claude/Clash/Mihomo/WSL。**

> **最新状态更新：新 VM 已在用户自己的 Windows HOST 创建，准确 ID `4fd64c9b-5e10-401a-a834-d3996200e315`，关机、零网卡。首次全配置读回发现动态内存为 true，后由用户仅对准确新 VM 执行 `Set-VMMemory`，返回固定启动内存 4 GiB / `DynamicMemoryEnabled=False` / `Off`。完整时间线见 [A.7.34](A734-HOST-VM-CREATED-DYNAMIC-MEMORY-DEVIATION-2026-10-28.md)。** 下文原始 CI、下载、执行命令为历史交付材料，不是再次创建的指令；**不要重跑创建脚本**。Guest OS/恢复演练/WFP 仍未完成；[A.7.36](A735-OFFLINE-WINDOWS-ISO-INVENTORY-AND-AUTHENTICITY-GATE-2026-10-28.md) 已验证 ISO 的 SHA-256 与微软官方简体中文 x64 基准一致，且 [A.7.39](A739-VTPM-FOUR-BYTE-PLACEHOLDER-CORRECTION-2026-10-28.md) 已由用户本机实际启用并核验 vTPM True、Key Protector 5207 字节。下一步为 [A.7.40 新 VM 离线 ISO/DVD/UEFI 首启动准备](A740-WIN11-ISO-OFFLINE-DVD-BOOT-PREPARATION-2026-10-28.md)（未执行）。

## 最终只读 CI 证据

[GitHub Actions #40654198122](https://github.com/KleeCat/claude-network-guard/actions/runs/40654198122)：测试提交 `11a3486645e56615a8447eb5ad0bb0ceb86cbc8b`；2026-10-28 08:04:20 UTC 创建，08:04:51 UTC（17:04:51 JST）结束，最终 **SUCCESS**，artifacts **0**。

- Ubuntu **472/472 Python 测试 OK**，包含本阶段 **24** 项只读 PowerShell 来源/安全负例和之前 A.7.19–A.7.32 的仓库门禁；源 SHA-256 与下列源一致。
- Windows runner **24/24 A733 静态测试通过**，并使用 PowerShell 自身 AST Parser.ParseFile 解析 PS1 **无语法错误**；明确日志 `A733_WINDOWS_POWERSHELL_SYNTAX_PARSE_OK`、`A733_ONLY_PARSER_NO_VM_SCRIPT_EXECUTION`、`A733_VM_NOT_CREATED_BY_CI=True`、`A733_NO_WFP_WRITER_OR_HOST_NETWORK_EXECUTION`。
- 新工作流已恢复 **workflow_dispatch-only**、permissions.contents:read、checkout.persist-credentials:false、无上传操作；当前主仓库 **46** 个工作流通过手动/只读门禁。

**重要：CI 既未执行 New-VM，也未对用户 Windows 主机进行真实行为验证**；只证明源代码固定、负面静态审计和语法可解析，不是新 VM 实际创建成功证据。

## 本轮真实成果与运行状态

- 源码：`a733_prepare_separate_offline_hyperv_vm.ps1`，逐字节 SHA-256 **48F9FE81A834746B01AEC29C17D1699F022DC4AC905FEECCA014A9D9433C3E43**。仓库另外提供纯 Python 来源审计、24 项静态安全负例与 CI Windows PowerShell AST **纯语法解析**，不执行 PowerShell 脚本。
- 需要在用户**自己的 Windows 管理员 PowerShell** 上运行；ChatGPT 当前没有连接宿主 Hyper-V 控制台，GitHub runner 也禁止代替用户创建/启动 WFP 实验 VM。**该结论仅对应最初静态交付时点；后续已获得用户本机创建与修正证据，当前 VM_CREATED_AND_CONFIG_ACCEPTED，见 A.7.34。**
- 安全预期 VM：`CNG-A7-Disposable-Offline-20261028`，Gen2、Secure Boot On、2 vCPU、4 GiB RAM、单独新建 64 GiB 动态 VHDX，关机，AutomaticStartAction Nothing，自动检查点禁用，**零虚拟网卡**、无任何 vSwitch、不挂 ISO、不启动 guest、不运行 WFP。
- 预检必须确认原 `CNG-WFP-Lab` 为 Off、无连接交换机、`Before-WFP-Lab` 检查点只有一个且标识不变。对原 VM 没有任何 Set/Remove/Start 操作。新 VM 名称或目标目录存在即拒绝覆盖；存储限本地固定盘且至少剩余 80 GiB，主机 RAM 至少 8 GiB。
- 新对象创建一旦部分失败，不自动删除任何 VM/VHDX，停机核验。**本文件不批准安装/启动真实 WFP 程序。**

## 历史本机执行交付（已完成，不要重复执行）

用户已经在 **2026-10-28 16:57 JST** 明确同意创建新的独立 VM；无需再次征求同一项创建许可。最初交付时缺少用户 Windows 宿主的实际执行结果；**现在已获得并归档**，见 A.7.34。现有 ChatGPT 执行器仍不是 Windows 宿主的管理员 PowerShell 通道。

### 取得已经验证的脚本

不要求本机已经 checkout 整个仓库。可在已登录 GitHub 的浏览器中打开[固定提交中的 PS1](https://github.com/KleeCat/claude-network-guard/blob/6735f943e9e7d950eee9f59244e19c15bed9c4f9/claude-network-guard-v3.1.4/a733_prepare_separate_offline_hyperv_vm.ps1)，使用 **Download raw file** 下载。保持文件名为 `a733_prepare_separate_offline_hyperv_vm.ps1`，不要另存成 HTML。下载到本机的文件必须是 **7649 字节**，SHA-256 为 **48F9FE81A834746B01AEC29C17D1699F022DC4AC905FEECCA014A9D9433C3E43**。

### 在 HOST 管理员 PowerShell 中一次粘贴

以下完整块先检查下载文件 SHA-256，再仅对该已核对文件解除下载标记；不修改系统执行策略。随后运行原脚本的预检与显式创建，最后通过 Hyper-V 只读命令取回真实配置。整个 `& { ... }` 块一次粘贴，避免后续命令被交互提示误当输入。

脚本路径可通过文件的“复制为路径”取得。存储目录可直接回车使用 Hyper-V 默认目录，或输入**已存在的本地固定盘文件夹**；该盘须至少剩余 80 GiB。若选择自定义路径，同一值用于预检和创建。确认提示仅针对本次新 VM 创建。

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $cngScript = (Read-Host '粘贴下载的 PS1 完整路径，可带双引号').Trim().Trim('"')
    $cngExpected = '48F9FE81A834746B01AEC29C17D1699F022DC4AC905FEECCA014A9D9433C3E43'
    if (-not (Test-Path -LiteralPath $cngScript -PathType Leaf)) {
        throw '找不到脚本，请检查完整路径。'
    }
    if ((Get-FileHash -LiteralPath $cngScript -Algorithm SHA256).Hash -ne $cngExpected) {
        throw '脚本 SHA-256 不匹配，停止；请重新取得指定版本。'
    }
    Unblock-File -LiteralPath $cngScript

    $cngRoot = (Read-Host '现有本地存储文件夹；直接回车使用 Hyper-V 默认目录').Trim().Trim('"')
    $cngArgs = @{}
    if (-not [string]::IsNullOrWhiteSpace($cngRoot)) {
        $cngArgs.StorageRoot = $cngRoot
    }

    # 第一遍只读预检；失败会终止整个块。
    & $cngScript @cngArgs
    # 第二遍创建；在 PowerShell 的确认提示里按 Y。
    & $cngScript @cngArgs -Create

    # 下面全部只读：补充源脚本尚未逐项输出的实际配置。
    $cngVM = Get-VM -Name 'CNG-A7-Disposable-Offline-20261028' -ErrorAction Stop
    $cngDisks = @(Get-VMHardDiskDrive -VM $cngVM -ErrorAction Stop)
    if ($cngDisks.Count -ne 1) { throw '新 VM 的磁盘数量不是 1，停止核验。' }
    $cngVhd = Get-VHD -Path $cngDisks[0].Path -ErrorAction Stop
    $cngMemory = Get-VMMemory -VM $cngVM -ErrorAction Stop
    $cngCpu = Get-VMProcessor -VM $cngVM -ErrorAction Stop
    $cngFirmware = Get-VMFirmware -VM $cngVM -ErrorAction Stop
    Write-Host 'A733_READBACK_BEGIN'
    [pscustomobject][ordered]@{
        VMName = $cngVM.Name
        VMId = [string] $cngVM.Id
        State = [string] $cngVM.State
        Generation = $cngVM.Generation
        ProcessorCount = $cngCpu.Count
        StartupMemoryGiB = $cngMemory.Startup / 1GB
        DynamicMemoryEnabled = $cngMemory.DynamicMemoryEnabled
        AutomaticStartAction = [string] $cngVM.AutomaticStartAction
        AutomaticCheckpointsEnabled = $cngVM.AutomaticCheckpointsEnabled
        CheckpointType = [string] $cngVM.CheckpointType
        SecureBoot = [string] $cngFirmware.SecureBoot
        NetworkAdapterCount = @(Get-VMNetworkAdapter -VM $cngVM -ErrorAction Stop).Count
        DiskCount = $cngDisks.Count
        DiskFormat = [string] $cngVhd.VhdFormat
        DiskType = [string] $cngVhd.VhdType
        DiskVirtualSizeGiB = $cngVhd.Size / 1GB
        HasParentDisk = -not [string]::IsNullOrWhiteSpace([string] $cngVhd.ParentPath)
        MountedIsoCount = @(Get-VMDvdDrive -VM $cngVM -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string] $_.Path) }).Count
    } | ConvertTo-Json -Depth 3
    Write-Host 'A733_READBACK_END'
}
```

用户本机已经实际输出 `A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True`、`A733_CREATED_VM_STATE=Off`、`A733_CREATED_VM_NETWORK_ADAPTERS=0` 和 `A733_ORIGINAL_LAB_UNCHANGED_CHECKS_PASSED=True`，因此源脚本的创建检查已通过。补充 JSON 读回应与下表相符，才能确认完整计划配置：

| 配置 | 预期 |
| --- | --- |
| State / Generation | Off / 2 |
| ProcessorCount / StartupMemoryGiB | 2 / 4 |
| DynamicMemoryEnabled | false |
| AutomaticStartAction / AutomaticCheckpointsEnabled | Nothing / false |
| CheckpointType / SecureBoot | Standard / On |
| NetworkAdapterCount / MountedIsoCount | 0 / 0 |
| DiskCount / DiskFormat / DiskType | 1 / VHDX / Dynamic |
| DiskVirtualSizeGiB / HasParentDisk | 64 / false |

**创建阶段 A733 输出及 A733_READBACK_BEGIN/END 的完整 JSON 已由用户提供并归档于 A.7.34。** 磁盘路径可隐藏；不要隐藏错误码。JSON 是只读结果，不自动把不匹配项算作成功。

任何红色错误、预检拒绝、配置不符或部分创建，均停在当前状态，不自行删 VM/目录、不修改原实验机、不反复重跑。若用户拒绝创建确认，本块随后的查询会报告新 VM 不存在，这不表示已创建。若本机执行策略仍阻止脚本，保留完整错误，不自动更改系统或组织策略。

## 续接核验记录

已实际读取两份会话导出、当前 main `6735f943e9e7d950eee9f59244e19c15bed9c4f9`、上列 CI 的两个 job 原始日志及 artifacts 接口；确认 472 项测试、24 项 Windows 静态测试和 PowerShell 语法解析成功，artifacts=0。附件最后停在创建文件请求，远端已经完成 A733，故本次复用原样脚本，不重复实现、不把语法 CI 充作 HOST 行为测试。

本节描述提交时的静态交付历史；之后用户已在 HOST 运行并回传实际创建、配置及内存修正读回（见 A.7.34）。原 PS1 字节及已验证 SHA-256 未改变。既有 A.7.33 源脚本创建时未显式关闭动态内存，导致本机实测 `DynamicMemoryEnabled=true`，此偏差已在新 VM 上单独修正且核验为 false。

## 新 VM 创建后仍必须独立完成

已获得并从用户本机哈希验证 `D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso` 与微软官方简体中文 x64 基准一致。**已完成**准确新 VM 的本地 Key Protector 和 vTPM True 实际读回（见 A.7.39）。**下一步**按 A.7.40 仅向准确新 VM 离线挂载已经验哈希的 ISO 并调整 DVD 首启动顺序，完成读回后再安排完全离线 Windows 安装、无需网络的 console、干净 checkpoint 与**不含 WFP 的快照恢复演练**。安装/恢复目前还没完成。

A.7.32 的 `a732_wfp_guest_approval_manifest.json` 必须保持缺失字段和 NOT_GRANTED，直到可从真实 VM 查询出准确身份、Guest 镜像 SHA、离线恢复证明。新 VM 创建许可**不是**执行 WFP/BFE writer 的许可；后者需为精确 A7-01 范围与固定构建单独评审。

**最新：本机新 VM 已创建且计划配置验收通过；Guest Windows、离线控制台与快照恢复仍待完成（ISO 已通过官方 SHA 校验；vTPM 已启用）；PRODUCTION NO-GO；原 VM/网络/真实软件不动。**

## 官方依据

[New-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vm) · [Set-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vm) · [Remove-VMNetworkAdapter](https://learn.microsoft.com/en-us/powershell/module/hyper-v/remove-vmnetworkadapter) · [Get-VMHardDiskDrive](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmharddiskdrive)
