# A.7.41 — 只通过本地 VMConnect 启动准确新 VM 的 Windows 11 离线安装引导

**2026-10-28 JST；首次 UEFI DVD 启动失败后，用户后续实测已进入 Windows 11 安装器、完成 Windows 11 专业版安装及离线 OOBE；A.7.43 宿主+客户机 PowerShell Direct 实测 26300.9457 与零网卡 PASS。尚无干净检查点/恢复演练/WFP，PRODUCTION NO-GO。**

> **已收到用户本机 VMConnect 屏幕截图（不是 CI）。** 标题显示准确新 VM 名称 `CNG-A7-Disposable-Offline-20261028`，UEFI Boot Summary 显示 `SCSI DVD (0,1): The boot loader failed`，`SCSI Disk (0,0): The boot loader did not load an operating system`。这是一项真实的安装引导失败证据，不能再写成 BOOT NOT YET EXECUTED，也不能写成安装器已经成功引导。下一步见 [A.7.42 最小引导重试与失败分流](A742-UEFI-DVD-BOOT-LOADER-FAILED-FIRST-RETRY-2026-10-28.md)。

## 用户 HOST 已完成的证据（不属于本步骤的启动）

A.7.33–A.7.39：新 VM `CNG-A7-Disposable-Offline-20261028`（ID `4fd64c9b-5e10-401a-a834-d3996200e315`），Gen2、2vCPU、固定 4 GiB、Secure Boot On、vTPM True、本地保护器存在、唯一 64GiB 新 VHDX、Off、零网卡；旧 `CNG-WFP-Lab` Off/无已连接 vSwitch/原快照前后 ID 匹配。Windows ISO `D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso` 的 SHA-256 已与微软官方简体中文 x64 发布值匹配。

用户 A.7.40 Windows PowerShell 真实输出再次确认该 ISO 哈希匹配、DVD 已附接、`BootOrder[0].Device.Id` 精确对应 DVD 设备 ID、`BootType=Drive`、DVD 路径正确、VM Off、零网卡、旧实验机不变。**不重复运行 A.7.40 挂载脚本**。

## 官方依据

[微软 Hyper-V 创建后启动与连接指南](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/create-a-virtual-machine-in-hyper-v)：在 Hyper-V 管理器先对准确目标 VM 选择“连接”，在虚拟机连接窗口“操作 → 启动”；微软也给出 `VMConnect.exe localhost "TestVM"` 的本地命令。 [微软 VMConnect 使用说明](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/virtual-machine-connection)：本地 VMConnect 用于控制台访问、操作无操作系统/离线虚拟机，不依赖 Guest 网络。安装引导中可能出现短暂的“Press any key to boot from CD/DVD”，须在 VMConnect 窗口内及时输入一键。

## 安全方法和需要用户亲自干预的边界

先在管理员 PowerShell 做只读 preflight（准确新 VM ID / Off / 零网卡 / 唯一 VHDX / 正确挂载 ISO / DVD BootOrder ID / 固定 4 GiB / Secure Boot / vTPM / 原 Lab 保持隔离），再调用 `vmconnect.exe` 打开这台 VM 的本地控制台。**下面命令本身完全不调用 `Start-VM`**；控制台打开后，由用户在该准确 VM 的“操作 → 启动”点击一次，实时观察画面。VMConnect 打开 GUI 可能会阻塞原 PowerShell 直到关闭窗口，属于正常表现。

**停止点：只观察到 Windows 安装器的第一屏（选择语言或“Windows 安装程序”等）。** 此时先截图发回；不要先点“立即安装”、格式化/删除任何磁盘分区、连接网络适配器、选择主机共享本地驱动器或启用增强会话。安装和 Windows 首次设置另行按 Guest 屏幕推进。无 ISO 引导、UEFI Boot Manager、TPM 恢复错误、黑屏或安装错误时，保存画面，停止本阶段，不修改固件/网卡或直接重跑旧脚本。

## 用户本机管理员 PowerShell：先只读门禁，之后只打开控制台

```powershell
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Hyper-V -ErrorAction Stop

    $name = 'CNG-A7-Disposable-Offline-20261028'
    $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx'
    $iso = 'D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso'

    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.Id -ne $id -or [string]$vm.State -ne 'Off' -or
        $vm.Generation -ne 2 -or
        @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'A741_ABORT_NEW_VM_ID_OFF_OR_ZERO_NETWORK_MISMATCH'
    }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path,$disk,
            [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A741_ABORT_DISK_PATH_MISMATCH'
    }
    $dvd = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    $fw = Get-VMFirmware -VM $vm -ErrorAction Stop
    $boot = @($fw.BootOrder)
    if ($dvd.Count -ne 1 -or $boot.Count -lt 1 -or
        $null -eq $boot[0].Device -or
        -not [string]::Equals([string]$dvd[0].Path,$iso,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$boot[0].Device.Id,
            [string]$dvd[0].Id,[System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A741_ABORT_DVD_ISO_OR_FIRST_BOOT_MISMATCH'
    }
    $memory = Get-VMMemory -VM $vm -ErrorAction Stop
    $security = Get-VMSecurity -VM $vm -ErrorAction Stop
    if ($memory.Startup -ne 4GB -or $memory.DynamicMemoryEnabled -or
        [string]$fw.SecureBoot -ne 'On' -or -not $security.TpmEnabled) {
        throw 'A741_ABORT_FIXED_MEMORY_SECUREBOOT_OR_VTPM_MISMATCH'
    }
    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $snap = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
        Where-Object { $_.Name -ceq 'Before-WFP-Lab' })
    if ([string]$old.State -ne 'Off' -or $snap.Count -ne 1 -or
        @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) {
        throw 'A741_ABORT_OLD_LAB_ISOLATION_MISMATCH'
    }
    if (-not (Test-Path -LiteralPath $iso -PathType Leaf)) {
        throw 'A741_ABORT_ISO_FILE_NOT_FOUND'
    }

    Write-Host 'A741_PREBOOT_ID_OFF_ZERO_NETWORK_DVD_VTPM_VERIFIED=True'
    Write-Host 'A741_VMCONNECT_OPENING_NO_VM_BOOT=True'
    Write-Host 'A741_WFP_EXECUTION_AUTHORIZED=False'

    # Opens the local console ONLY. It does not boot or install Windows.
    & "$env:windir\System32\vmconnect.exe" localhost $name
}
```

## 用户在 VMConnect 中的唯一启动动作

1. 核对 VMConnect 标题显示 `CNG-A7-Disposable-Offline-20261028`、当前 `关机/Off`。
2. 点击 VMConnect 菜单“操作 → 启动”（或绿色启动按钮）。**只启动这一台新 VM**，不启动原 `CNG-WFP-Lab`。
3. 如果短暂出现 `Press any key to boot from CD or DVD...`，单击 VMConnect 黑色显示区域并立即按一次空格。若已错过，保留屏幕截图，不盲目更改启动顺序。
4. 一旦看到 Windows 安装器第一个语言/安装欢迎页面即截图并回传；这只是 boot reached installer，不证明 Guest Windows 已安装或成功恢复。

**当前 WFP scope 仍 NOT_APPROVED/NOT_RUN。** 禁止在用户 HOST/旧 Lab 修改 WFP、防火墙、网络、Clash/Mihomo、Claude、WSL。新 VM 始终零网卡，安装期间任何网络强制要求不能以临时添加 vSwitch 解决；如 OOBE 阻塞，另行评审可审核的合法离线方案。安装完成后的干净快照与真正无 WFP 回滚演练仍是进入 Guest WFP 实验的前置条件。

## A.7.41 HOST 屏幕实际结果：UEFI Boot Summary，未进入 Windows 安装程序

2026-10-28 JST 用户上传的 VMConnect 截图呈现：

```text
Microsoft Hyper-V UEFI
Virtual Machine Boot Summary
1. SCSI DVD (0,1)
   The boot loader failed.
2. SCSI Disk (0,0)
   The boot loader did not load an operating system.
```

Hyper-V 窗口标题明确是本次新 VM；没有证据表明用户已看到并按下 DVD 的短暂按键确认提示。第二项表示全新空白磁盘尚未含已安装的操作系统，符合先前 A.7.33 创建预期；**不是 VHDX 损坏的证明**。第一项本身不区分“错过 press any key 提示”和“Secure Boot 签名/固件兼容问题”，ISO SHA 已在 A.7.36 / A.7.40 与微软官方值一致。**严禁以此错误为由删除/重建 VM、取消 Secure Boot、取消 vTPM、接 vSwitch 或改旧 Lab。**

最小下一步：只在准确 VMConnect 控制台内使用“操作 → 重置”重新进入 DVD 引导，同时迅速在 VM 控制台按空格，直到看到 Windows 安装首屏；如果仍显示同样错误，停止并只读审查新 VM 的 SecureBootTemplate、宿主与虚拟固件兼容性。此项重置需要用户在 HOST GUI 操作，未有用户执行反馈前，状态仍为 `BOOT_FAILED_PENDING_ONE_RETRY`；不得暗示已经修复。

## 后续纠偏与完成状态（2026-10-28 JST）

先前 Boot Summary 失败是**历史时间点**的真实现象，不是最新状态；用户随后上传新的 VMConnect 截图，明确显示 Windows 11 安装语言选择界面，并继续选择 Windows 11 专业版、正确的唯一 64GiB 未分配虚拟硬盘、完成 Windows 安装和 OOBE 本地账户创建。用户随后又以 PowerShell Direct 验证实际客户机版本为 Windows 11 专业版 `26300.9457`、Guest 物理网卡 0、HOST VM 网卡 0，证据见 [A.7.43](A743-HOST-POWERSHELL-DIRECT-OFFLINE-GUEST-VERIFICATION-2026-10-28.md)。不能凭该成功事实倒推失败的唯一根因；没有验证 Windows Boot Manager 的完整安全启动事件归因。**下一阶段 [A.7.44](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md) 尚未运行**。
