# A.7.33 — 新的离线 Hyper-V 测试 VM：已准备受限创建脚本，尚未在 HOST 执行

**2026-10-28 JST。用户同意新建一台独立 VM；仅允许该 VM 的创建/离线准备。不授权 WFP writer、创建或连接交换机、修改主机网络、启动原 CNG-WFP-Lab 或使用真实 Claude/Clash/Mihomo/WSL。**

## 最终只读 CI 证据

[GitHub Actions #40654198122](https://github.com/KleeCat/claude-network-guard/actions/runs/40654198122)：测试提交 `11a3486645e56615a8447eb5ad0bb0ceb86cbc8b`；2026-10-28 08:04:20 UTC 创建，08:04:51 UTC（17:04:51 JST）结束，最终 **SUCCESS**，artifacts **0**。

- Ubuntu **472/472 Python 测试 OK**，包含本阶段 **24** 项只读 PowerShell 来源/安全负例和之前 A.7.19–A.7.32 的仓库门禁；源 SHA-256 与下列源一致。
- Windows runner **24/24 A733 静态测试通过**，并使用 PowerShell 自身 AST Parser.ParseFile 解析 PS1 **无语法错误**；明确日志 `A733_WINDOWS_POWERSHELL_SYNTAX_PARSE_OK`、`A733_ONLY_PARSER_NO_VM_SCRIPT_EXECUTION`、`A733_VM_NOT_CREATED_BY_CI=True`、`A733_NO_WFP_WRITER_OR_HOST_NETWORK_EXECUTION`。
- 新工作流已恢复 **workflow_dispatch-only**、permissions.contents:read、checkout.persist-credentials:false、无上传操作；当前主仓库 **46** 个工作流通过手动/只读门禁。

**重要：CI 既未执行 New-VM，也未对用户 Windows 主机进行真实行为验证**；只证明源代码固定、负面静态审计和语法可解析，不是新 VM 实际创建成功证据。

## 本轮真实成果与运行状态

- 源码：`a733_prepare_separate_offline_hyperv_vm.ps1`，逐字节 SHA-256 **48F9FE81A834746B01AEC29C17D1699F022DC4AC905FEECCA014A9D9433C3E43**。仓库另外提供纯 Python 来源审计、24 项静态安全负例与 CI Windows PowerShell AST **纯语法解析**，不执行 PowerShell 脚本。
- 需要在用户**自己的 Windows 管理员 PowerShell** 上运行；ChatGPT 当前没有连接宿主 Hyper-V 控制台，GitHub runner 也禁止代替用户创建/启动 WFP 实验 VM。**没有用户宿主机实际创建成功的证据，因此新 VM 状态仍为 NOT_CREATED。**
- 安全预期 VM：`CNG-A7-Disposable-Offline-20261028`，Gen2、Secure Boot On、2 vCPU、4 GiB RAM、单独新建 64 GiB 动态 VHDX，关机，AutomaticStartAction Nothing，自动检查点禁用，**零虚拟网卡**、无任何 vSwitch、不挂 ISO、不启动 guest、不运行 WFP。
- 预检必须确认原 `CNG-WFP-Lab` 为 Off、无连接交换机、`Before-WFP-Lab` 检查点只有一个且标识不变。对原 VM 没有任何 Set/Remove/Start 操作。新 VM 名称或目标目录存在即拒绝覆盖；存储限本地固定盘且至少剩余 80 GiB，主机 RAM 至少 8 GiB。
- 新对象创建一旦部分失败，不自动删除任何 VM/VHDX，停机核验。**本文件不批准安装/启动真实 WFP 程序。**

## 用户本机执行（仅一次实际需要本机权限的干预）

从本机已经 checkout 的私有仓库顶层，在**管理员 PowerShell** 里：

**1. 先只读预检**
& '.\claude-network-guard-v3.1.4\a733_prepare_separate_offline_hyperv_vm.ps1'

应出现 `A733_PREVIEW_ONLY=True` 和 `A733_VM_NOT_CREATED=True`，并输出未来新虚拟磁盘的准确路径。如果显示原 VM 已运行、连接交换机、快照身份不符、重名或容量不足，脚本直接拒绝创建，不能绕过。

**2. 明确创建新 VM（第二次互动确认仍有效）**
& '.\claude-network-guard-v3.1.4\a733_prepare_separate_offline_hyperv_vm.ps1' -Create

PowerShell 会再询问是否允许 Create。操作仅限这个新 VM 和专属 VHDX，不更改/复制原 VM。若默认 Hyper-V 文件夹空间不够，可预先准备已有的本地固定盘文件夹，再对**预检与创建两次命令**分别添加 `-StorageRoot 'D:\HyperV-Labs'`，脚本不会创建整个存储根目录。

只有真实本机输出 `A733_NEW_VM_OFFLINE_CREATION_VERIFIED=True`、`A733_CREATED_VM_STATE=Off`、`A733_CREATED_VM_NETWORK_ADAPTERS=0` 和 `A733_ORIGINAL_LAB_UNCHANGED_CHECKS_PASSED=True`，才能记录新 VM 创建成功；**CI 通过不能冒充这一步**。可把这些输出（隐去不愿分享的磁盘路径或设备信息）带回继续。

## 新 VM 创建后仍必须独立完成

先提供本机现成、合法的离线 Windows 安装 ISO/受信任镜像，在新 VM 离线安装 Windows、确认 console 能够完全不依赖网络访问、建立干净 checkpoint，并**实际做一次不含 WFP 的快照恢复演练**。它们目前还没完成。

A.7.32 的 `a732_wfp_guest_approval_manifest.json` 必须保持缺失字段和 NOT_GRANTED，直到可从真实 VM 查询出准确身份、Guest 镜像 SHA、离线恢复证明。新 VM 创建许可**不是**执行 WFP/BFE writer 的许可；后者需为精确 A7-01 范围与固定构建单独评审。

**最终：本机 VM 创建仍需执行；PRODUCTION NO-GO；原 VM/网络/真实软件不动。**

## 官方依据

[New-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vm) · [Set-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vm) · [Remove-VMNetworkAdapter](https://learn.microsoft.com/en-us/powershell/module/hyper-v/remove-vmnetworkadapter) · [Get-VMHardDiskDrive](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmharddiskdrive)
