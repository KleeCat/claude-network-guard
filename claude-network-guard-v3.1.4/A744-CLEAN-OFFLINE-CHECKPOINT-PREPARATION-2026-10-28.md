# A.7.44 — Windows 11 独立零网卡 Guest 的正常关机、安装 ISO 弹出和干净检查点准备

**2026-10-28 JST；HOST PREWRITE CHECKS EXECUTED, ABORTED ON GUEST BITLOCKER READBACK (ProtectionStatus=Off, EncryptionPercentage=100)；NO STOP/ISO EJECT/CHECKPOINT；USER LATER REBOOTED HOST AND REPORTS NEW VM OFF (POSTREBOOT UNVERIFIED)；RESTORE DRILL/WFP NOT RUN；PRODUCTION NO-GO。**

## 真实前置证据

[A.7.43](A743-HOST-POWERSHELL-DIRECT-OFFLINE-GUEST-VERIFICATION-2026-10-28.md) Windows HOST 实测 `Invoke-Command -VMId` PowerShell Direct 成功，Guest `Microsoft Windows 11 专业版`，Build `26300.9457`，Windows Guest 物理网卡数 0，HOST Hyper-V 新 VM 网络适配器数 0。准确新 VM ID 为 `4fd64c9b-5e10-401a-a834-d3996200e315`，当前 Running、Gen2、固定 4GiB、vTPM True、正确唯一 64GiB VHDX；旧 Lab Off、原检查点、无连接 vSwitch。

**新阶段有状态操作仅属于准确的新 VM**：先验证 Guest BitLocker 没有保护/未加密、宿主 D 盘至少剩余 20GiB、旧 VM 不变；调用不带 `-Force` / `-TurnOff` 的 `Stop-VM -VM $vm` 请求 Guest 正常关机，检查确实 Off；给新 VM 的唯一 DVD `Set-VMDvdDrive -Path $null` 弹出 ISO，保留整个 UEFI BootOrder（不把安装后的 Windows Boot Manager 入口误删或改写），从 Off 状态创建一个 Standard checkpoint：`A7-Clean-Win11-Offline-Baseline`；再读回准确唯一检查点、Off、无网卡和旧 VM 不变。

操作约束：不关闭/不修改原 `CNG-WFP-Lab`、`Before-WFP-Lab`，不调整宿主/Guest 网卡、vSwitch、Clash、WSL、HOST WFP/防火墙，不安装真实 Claude，不运行或授权任何 WFP writer，不自动删除/恢复检查点，也不修改 vTPM 或密钥保护器。

**硬门禁**：预检不匹配则在写入前停止；若已有新 VM checkpoint 则停止，防止建立无法归因的链；如果 Guest BitLocker `ProtectionStatus` 不是 `Off` 或 `EncryptionPercentage` 不为 0，就停止并先单独规划密钥/恢复，不打印 BitLocker 恢复密钥。`Stop-VM` 后如没有真实 Off 则不作任何强制断电。若 DVD 弹出、检查点创建或末尾核验有任何异常，则保留现状，不自行重跑或删除任何 `.avhdx` 文件。

依据：微软 [Stop-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/stop-vm) 文档说明默认采用客户机 OS 正常关机，`-TurnOff` 为断电模拟，不能代替。微软 [Set-VMDvdDrive](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmdvddrive) 的 Example 2 明确 `-Path $null` 弹出 ISO；微软 [Checkpoint-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/checkpoint-vm) 支持指定 VM 和 `-SnapshotName`；[Hyper-V Checkpoints](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints) 说明 Standard 检查点及其并非完整备份。考虑 EFI Windows Boot Manager 是 NVRAM 启动来源，当前阶段**刻意保留原 BootOrder**；ISO 已弹出，不需要把 HDD 强行放在第一位，后续通过实际 Guest 重启确认引导。

## 首次本机实际执行：BitLocker 安全门禁主动停止

用户于 2026-10-28 JST 提供真实 HOST 管理员 PowerShell 输出（保存在会话上传的 Windows Po.md）；实际执行到：
```text
A744_GUEST_BITLOCKER_PROTECTION=Off
A744_GUEST_BITLOCKER_ENCRYPTION_PERCENT=100
A744_ABORT_BITLOCKER_ENCRYPTION_OR_PROTECTION_REVIEW
```
这一结果来自 **PowerShell Direct 成功读回的 Guest BitLocker C: 状态**。按原脚本控制流，因加密百分比 100 而在 `A744_ALL_PREWRITE_GATES_PASSED=True` 之前 throw；**从未执行 Stop-VM / Set-VMDvdDrive / Checkpoint-VM**。这是 fail-closed 设计生效，不是 Windows 安装失败。微软 BitLocker operations guide 指明 Protection Off 但仍 FullyEncrypted 可见于自动设备加密待激活、clear-key 或保护挂起等情况；需要读回 `VolumeStatus`、`EncryptionMethod`、`KeyProtectorType`（不要打印 RecoveryPassword/密钥）判定，不能直接声称磁盘已解密。不得自动启用/暂停/解密 BitLocker，不更改 vTPM / UEFI / 启动顺序以绕过检查。

随后用户明确报告 **重启 Windows HOST 后新 VM 已关闭**；原新 VM 自动启动动作为 Nothing，因此这是预期运行行为，但目前还没有重启后的宿主 PowerShell 读回（具体 Off/Save/错误状态以现场命令为准）。**旧 A.7.44 脚本不可不加修改地重跑**，因为它要求 Running 且会再次被 BitLocker 非零加密门禁中止。下一步是宿主只读核对准确新 VM ID/name/Off/零网卡/唯一磁盘/ISO 未变/无 checkpoint/旧 Lab Off，确认后可安全启动新 VM 并通过 PowerShell Direct 只读诊断 BitLocker。之后再重新设计 checkpoint 安全门禁，需妥善考虑 BitLocker 已加密卷和 vTPM 状态的一致性及可恢复性；绝不可在尚无成功回滚证据的情况下执行 WFP。

## 宿主机管理员 PowerShell（每行以分号分隔，即使复制粘贴压成一行也不会损坏）

**此脚本尚未在用户 HOST 执行。** 执行前在 Guest 中保存未保存文件。运行时将提示输入本机 Guest 凭据（例如 `\.\CNG-Lab`；不记录、不上传密码）。执行中 VMConnect 会断开连接，这是正常关机行为。所有输出只包含非密钥元信息。首次遇错即停，无重复执行建议。

```powershell
& {
  $ErrorActionPreference = 'Stop';
  Import-Module Hyper-V -ErrorAction Stop;
  $id = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315';
  $name = 'CNG-A7-Disposable-Offline-20261028';
  $disk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028.vhdx';
  $iso = 'D:\ISO\Windows11_Client_x64_zh-cn_26300_9457.iso';
  $checkpoint = 'A7-Clean-Win11-Offline-Baseline';
  $vm = Get-VM -Id $id -ErrorAction Stop;
  if ($vm.Name -cne $name -or [string]$vm.State -ne 'Running' -or $vm.Generation -ne 2 -or @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'A744_ABORT_VM_ID_STATE_OR_NETWORK'; };
  $mem = Get-VMMemory -VM $vm -ErrorAction Stop;
  $sec = Get-VMSecurity -VM $vm -ErrorAction Stop;
  $fw = Get-VMFirmware -VM $vm -ErrorAction Stop;
  $hd = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop);
  $dvd = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop);
  if ($mem.Startup -ne 4GB -or $mem.DynamicMemoryEnabled -or -not $sec.TpmEnabled -or [string]$fw.SecureBoot -ne 'On' -or [string]$vm.CheckpointType -ne 'Standard' -or $vm.AutomaticCheckpointsEnabled -or $hd.Count -ne 1 -or -not [string]::Equals([string]$hd[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or $dvd.Count -ne 1 -or -not [string]::Equals([string]$dvd[0].Path,$iso,[StringComparison]::OrdinalIgnoreCase)) { throw 'A744_ABORT_CONFIG_DISK_DVD_OR_CHECKPOINT_TYPE'; };
  $pre = @(Get-VMSnapshot -VM $vm -ErrorAction Stop);
  if ($pre.Count -ne 0) { throw 'A744_ABORT_NEW_VM_ALREADY_HAS_CHECKPOINTS'; };
  $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop;
  $oldId = $old.Id;
  $oldSnap = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop | Where-Object { $_.Name -ceq 'Before-WFP-Lab' });
  if ([string]$old.State -ne 'Off' -or $oldSnap.Count -ne 1 -or @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) { throw 'A744_ABORT_OLD_LAB_BASELINE'; };
  $oldSnapId = $oldSnap[0].Id;
  $freeGiB = [math]::Round((Get-Volume -DriveLetter D -ErrorAction Stop).SizeRemaining / 1GB,2);
  if ($freeGiB -lt 20) { throw 'A744_ABORT_LOW_D_DRIVE_FREE_SPACE_UNDER_20GIB'; };
  $cred = Get-Credential -Message '请输入新 VM 的本地账户与密码（例如 .\CNG-Lab）；不会显示或上传密码';
  $bl = Invoke-Command -VMId $id -Credential $cred -ErrorAction Stop -ScriptBlock { $b = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop; [pscustomobject]@{ ProtectionStatus = [string]$b.ProtectionStatus; VolumeStatus = [string]$b.VolumeStatus; EncryptionPercentage = [int]$b.EncryptionPercentage } };
  Write-Host ('A744_GUEST_BITLOCKER_PROTECTION=' + [string]$bl.ProtectionStatus);
  Write-Host ('A744_GUEST_BITLOCKER_ENCRYPTION_PERCENT=' + [string]$bl.EncryptionPercentage);
  if ([string]$bl.ProtectionStatus -ne 'Off' -or [int]$bl.EncryptionPercentage -ne 0) { throw 'A744_ABORT_BITLOCKER_ENCRYPTION_OR_PROTECTION_REVIEW'; };
  Write-Host 'A744_ALL_PREWRITE_GATES_PASSED=True';
  Stop-VM -VM $vm -Confirm:$false -ErrorAction Stop;
  for ($i=0; $i -lt 60; $i++) { $now = Get-VM -Id $id -ErrorAction Stop; if ([string]$now.State -eq 'Off') { break; }; Start-Sleep -Seconds 2; };
  $now = Get-VM -Id $id -ErrorAction Stop;
  if ([string]$now.State -ne 'Off' -or @(Get-VMNetworkAdapter -VM $now -ErrorAction Stop).Count -ne 0) { throw 'A744_ABORT_GRACEFUL_SHUTDOWN_NOT_VERIFIED'; };
  Write-Host 'A744_GUEST_GRACEFUL_SHUTDOWN_VERIFIED=True';
  $currentDVD = @(Get-VMDvdDrive -VM $now -ErrorAction Stop);
  if ($currentDVD.Count -ne 1 -or -not [string]::Equals([string]$currentDVD[0].Path,$iso,[StringComparison]::OrdinalIgnoreCase)) { throw 'A744_ABORT_DVD_CHANGED_AFTER_SHUTDOWN'; };
  Set-VMDvdDrive -VMDvdDrive $currentDVD[0] -Path $null -ErrorAction Stop;
  $ejectedDVD = @(Get-VMDvdDrive -VMName $name -ErrorAction Stop);
  if ($ejectedDVD.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$ejectedDVD[0].Path)) { throw 'A744_ABORT_ISO_EJECT_READBACK_FAILED_STOP_NO_RETRY'; };
  Write-Host 'A744_INSTALL_ISO_EJECTED=True';
  $boot = @((Get-VMFirmware -VM $now -ErrorAction Stop).BootOrder);
  if ($boot.Count -lt 2) { throw 'A744_ABORT_BOOT_ORDER_UNEXPECTED_STOP_NO_RETRY'; };
  Write-Host ('A744_FIRMWARE_FIRST_BOOT_TYPE_PRESERVED=' + [string]$boot[0].BootType);
  $beforeCheckpoint = Get-VM -Id $id -ErrorAction Stop;
  if ([string]$beforeCheckpoint.State -ne 'Off' -or @(Get-VMNetworkAdapter -VM $beforeCheckpoint -ErrorAction Stop).Count -ne 0 -or @(Get-VMSnapshot -VM $beforeCheckpoint -ErrorAction Stop).Count -ne 0) { throw 'A744_ABORT_PRECHECKPOINT_STATE_CHANGED'; };
  Checkpoint-VM -VM $beforeCheckpoint -SnapshotName $checkpoint -ErrorAction Stop;
  $after = Get-VM -Id $id -ErrorAction Stop;
  $cp = @(Get-VMSnapshot -VM $after -ErrorAction Stop | Where-Object { $_.Name -ceq $checkpoint });
  $dvdFinal = @(Get-VMDvdDrive -VM $after -ErrorAction Stop);
  if ($after.Name -cne $name -or [string]$after.State -ne 'Off' -or @(Get-VMNetworkAdapter -VM $after -ErrorAction Stop).Count -ne 0 -or $cp.Count -ne 1 -or $dvdFinal.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dvdFinal[0].Path)) { throw 'A744_ABORT_CHECKPOINT_OR_OFFLINE_READBACK_FAILED_STOP_NO_RETRY'; };
  $oldAfter = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop;
  $oldSnapAfter = @(Get-VMSnapshot -VMName 'CNG-WFP-Lab' -ErrorAction Stop | Where-Object { $_.Name -ceq 'Before-WFP-Lab' });
  if ($oldAfter.Id -ne $oldId -or [string]$oldAfter.State -ne 'Off' -or $oldSnapAfter.Count -ne 1 -or $oldSnapAfter[0].Id -ne $oldSnapId -or @(Get-VMNetworkAdapter -VMName 'CNG-WFP-Lab' -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) }).Count -ne 0) { throw 'A744_ABORT_OLD_LAB_CHANGED_POSTCHECK_STOP_NO_RETRY'; };
  Write-Host 'A744_CLEAN_BASELINE_CHECKPOINT_VERIFIED=True';
  Write-Host ('A744_VM_ID=' + [string]$after.Id);
  Write-Host ('A744_VM_STATE=' + [string]$after.State);
  Write-Host ('A744_CHECKPOINT_NAME=' + [string]$cp[0].Name);
  Write-Host ('A744_CHECKPOINT_ID=' + [string]$cp[0].Id);
  Write-Host 'A744_NEW_VM_NETWORK_ADAPTERS=0';
  Write-Host 'A744_ORIGINAL_LAB_UNCHANGED=True';
  Write-Host 'A744_RESTORE_DRILL_NOT_PERFORMED=True';
  Write-Host 'A744_WFP_EXECUTION_AUTHORIZED=False';
  Write-Host 'A744_PRODUCTION_AUTHORIZED=False';
}
```

## 期待的准确输出与后续

必须看到 `A744_ALL_PREWRITE_GATES_PASSED=True`、`A744_GUEST_GRACEFUL_SHUTDOWN_VERIFIED=True`、`A744_INSTALL_ISO_EJECTED=True`、`A744_CLEAN_BASELINE_CHECKPOINT_VERIFIED=True`、唯一检查点 ID、`VM_STATE=Off`、零网卡与旧实验机不变才能记为 SUCCESS。本仓库文件不能自行在 Windows HOST 执行脚本。

完成此阶段后只把 checkpoint 当作实验回滚起点，**不能当完整独立备份**；随后 A.7.45 从 checkpoint 之后在新 Guest 里创建一个明确无害的标记文件，关闭 VM 并恢复这份独立 checkpoint，重新启动并独立核验标记文件不存在、同一 Guest 身份正常、零网卡与旧 Lab 不变。恢复演练不应跳过；WFP 始终 NO-GO。

## 重启后 A.7.45 启动预检差异定位（HOST READ-ONLY）

用户在 HOST 重启后尝试受限 A.7.45 `Start-VM` 命令，安全门禁回报 `A745_ABORT_REBOOT_PREFLIGHT_MISMATCH`；**没有执行 Start-VM**。后续用户使用只读 PowerShell 准确按 VM ID 取得：

```json
{
  "NewVMName": "CNG-A7-Disposable-Offline-20261028",
  "NewVMState": "Saved",
  "NewVMGeneration": 2,
  "NewVMNetworkAdapterCount": 0,
  "NewVMDiskCount": 1,
  "NewVMDiskPath": ["D:\\Hyper-V\\CNG-A7-Disposable-Offline-20261028\\Disk\\CNG-A7-Disposable-Offline-20261028.vhdx"],
  "ExpectedDiskMatch": true,
  "DiskExists": true,
  "NewVMCheckpointCount": 0,
  "AutomaticStartAction": "Nothing",
  "AutomaticStopAction": "Save",
  "OldVMState": "Off",
  "OldVMCheckpointNames": ["Before-WFP-Lab"],
  "OldVMConnectedSwitchCount": 0
}
```

**解释**：宿主重启应用 VM `AutomaticStopAction=Save`，所以新 VM 是 `Saved`（保存内存状态），而不是 `Off`；`AutomaticStartAction=Nothing` 则不会自启动。此前预检仅接受 `Off`，属于脚本对 `Saved` 的分支遗漏；VM 运行身份、硬盘与零网卡、原实验机快照均未发现偏差。正确行动是**仅针对 UUID 核验后的 Saved 新 VM，使用 `Start-VM -VM $v` 恢复其保存的执行状态**；不得用 `Remove-VMSavedState`、`Restart-VM`、`Stop-VM -TurnOff` 丢弃状态，也不应改动旧 VM。恢复后再次检查 Running/零网卡，并通过 PowerShell Direct 只读检查 Windows BitLocker `VolumeStatus`、`EncryptionMethod`、`LockStatus`、`ProtectionStatus`、`EncryptionPercentage` 与**仅 KeyProtectorType**（不得输出密钥/RecoveryPassword）。

**尚未收到恢复执行结果；A.7.44 Checkpoint NOT_CREATED，BitLocker Protection Off / Encrypted 100% 待澄清；WFP/生产仍 NO-GO。**

## A.7.45 主机 Saved 恢复成功与 Guest BitLocker 全量只读诊断（2026-10-28 JST）

用户在真实 HOST 管理员 PowerShell 通过安全预检后，对 UUID `4fd64c9b-5e10-401a-a834-d3996200e315` 的准确新 VM 执行 `Start-VM -VM $v`，成功从 Saved 恢复到 Running。随后使用 PowerShell Direct（本地凭据输入，未记录密码）读取客户机状态，结果原文如下：

```text
A745_SAVED_STATE_PREFLIGHT_PASSED=True
A745_VM_RESUMED_RUNNING=True
A745_NETWORK_ADAPTERS=0
A745_BITLOCKER_READBACK_BEGIN
{
  "VolumeStatus": "FullyEncrypted",
  "ProtectionStatus": "Off",
  "LockStatus": "Unlocked",
  "EncryptionPercentage": 100,
  "EncryptionMethod": "XtsAes128",
  "KeyProtectorTypes": "",
  "GuestPhysicalAdapterCount": 0
}
A745_BITLOCKER_READBACK_END
A745_NO_BITLOCKER_OR_CHECKPOINT_CHANGES=True
```

**解释与纠偏**：VM 确已运行且 HOST Hyper-V NIC=0、Guest physical NIC=0；卷显示 FullyEncrypted/XtsAes128，但 Protection Off、Unlocked、没有已列出的密钥保护器。微软 [BitLocker Overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/) 描述 Windows 11 安装后自动设备加密可能预配 clear-key、类似 suspended 状态；[GetProtectionStatus](https://learn.microsoft.com/en-us/windows/win32/secprov/getprotectionstatus-win32-encryptablevolume) 明确 Protection Off 时可表示密钥可在磁盘明文访问。该状态**不证明已启用 BitLocker 密钥保护/静态保密**，应避免在新 disposable VM 存放敏感材料。

由于这是独立 disposable VM，可以在**保留原有磁盘加密状态与 vTPM 原样不变**的前提下创建测试 checkpoint，并以实际恢复验证其可用性。原 A.7.44 脚本中 `EncryptionPercentage -ne 0` 即 abort 的门禁过于保守，**不能直接再次执行原脚本**；新安全路径应只针对同一 UUID 严格验证 Running、零 NIC、唯一正确磁盘、ISO、SecureBoot/vTPM、固定内存、Standard checkpoint、当前无 checkpoint、旧 Lab 状态/旧 checkpoint ID、D 盘可用容量，确认后只请求 Guest 正常关机，不做强制关机。Guest 真正 Off 后弹出已校验 Windows ISO，不改变 UEFI 启动顺序，然后创建命名 `A7-Clean-Win11-Offline-Baseline` 的一个离线 Standard checkpoint，并核验 VM Off/零 NIC/ISO 已弹出/checkpoint 唯一 ID/旧 Lab 未变。若任何步骤异常，停止，不重复执行，不删除 AVHDX，也不对已加密卷执行 Disable/Resume/Protect 等操作。

**当前只读诊断和恢复事实已经通过，checkpoint 尚未创建，回滚演练/WFP 均 NOT_RUN，生产 NO-GO。** 随后 A.7 的 checkpoint 恢复演练只做无害标记文件，不得在正式 WFP writer 运行前跳过。

## A.7.44 实际 HOST 执行：正常关机成功，ISO 弹出读回中止（20:10 JST）

用户在 2026-10-28 20:10 JST 上传新 HOST 管理员 PowerShell 实际输出：

```text
A744_PREFLIGHT_PASSED=True
A744_CLEAN_SHUTDOWN=True
A744_ABORT_ISO_EJECT_FAILED
```

精确控制流证明：新独立 VM 通过原脚本全部预写门禁，调用了正常关闭请求并核实 Off；随后对唯一 SCSI DVD 执行 `Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path $null`，但紧接着读取 `Get-VMDvdDrive -VMName` 并没有满足“唯一 DVD / Path 空白”的合取条件。**既不能断言 ISO 实际已经弹出，也不能断言没有弹出。** 由于该检查的 abort 在 `Checkpoint-VM` 前，**此次未执行创建 checkpoint**。没有执行 WFP，没有操作旧 Lab 或宿主网络。

微软 `Set-VMDvdDrive` 官方文档 Example 2 使用 `-Path $null` 表示弹出媒体；Hyper-V 操作实践说明有时需要片刻才能读回媒体更改。后续接续要求：**不重复执行会导致 Running 前检失败的原整段 A.7.44**；准确 UUID + Off + 零网卡 + 唯一 VHDX + 唯一 DVD SCSI (0,1) + vTPM/Secure Boot + 无 checkpoint + 旧 Lab Off/原 checkpoint ID + 20GiB 余量门禁；然后只读查询当前 DVD 是否已空或仍为已知官方 ISO。若仍为该 ISO，可对准确 VM 只再执行一次 `Set-VMDvdDrive -VMName ... -ControllerNumber 0 -ControllerLocation 1 -Path $null` 并进行有限次延迟读回；若出现任何其他 DVD 媒体/配置偏差则中止且无快照；验证 DVD 确实为空之后才调用一次 `Checkpoint-VM -VM ... -SnapshotName A7-Clean-Win11-Offline-Baseline`。最后验证唯一 ID、Off、零网卡、旧 Lab 一致；此后再启动（不依赖 ISO）及进行无害标记文件恢复演练。**目前尚无后续成功实测，Checkpoint NOT_CREATED / WFP NOT_RUN / PRODUCTION_NO_GO。**

## A.7.44R2 实际执行结果：预检通过、Checkpoint-VM 后最终读回中止（用户回传）

用户于 2026-10-29 JST 实际执行 A.7.44R2。输出顺序为：

```text
A744R2_PREFLIGHT_PASSED=True
A744R2_ABORT_FINAL_VERIFICATION
```

脚本在两条标记之间已调用 `Checkpoint-VM -VM $v -SnapshotName $baseline -ErrorAction Stop`，随后执行最终读回并因一项或多项合取条件不满足而中止。由于没有在报错前打印每个最终字段，**目前不能确认最终失败的具体谓词，也不能把 checkpoint 标记为通过；但不得假设没有创建 checkpoint。**

下一步必须先执行只读盘点，核实准确 VM UUID、状态、虚拟网卡、唯一磁盘路径、DVD Path、全部 checkpoint 的名称/ID/创建时间，以及原 `CNG-WFP-Lab` 和 `Before-WFP-Lab` ID 是否不变。不得重复 A.7.44R2、再次调用 Checkpoint-VM、删除/合并检查点或手工删除 AVHDX。仅在读回确认后决定下一步。

当前状态：`CHECKPOINT_CREATION_ATTEMPTED_FINAL_READBACK_FAILED`；`CHECKPOINT_VERIFIED=False`；`RESTORE_DRILL_NOT_RUN`；`WFP_NOT_RUN`；`PRODUCTION_NO_GO`。


## A.7.44R2 后续只读核验已确认检查点实际创建成功（2026-10-29 JST）

用户后续在 HOST 执行的只读诊断实际输出：

<escape>{
  "VMName": "CNG-A7-Disposable-Offline-20261028",
  "VMId": "4fd64c9b-5e10-401a-a834-d3996200e315",
  "VMState": "Off",
  "NetworkAdapterCount": 0,
  "DiskCount": 1,
  "DiskPaths": ["D:\\Hyper-V\\CNG-A7-Disposable-Offline-20261028\\Disk\\CNG-A7-Disposable-Offline-20261028_6F17507F-43A8-4458-A9BB-A94A253932AA.avhdx"],
  "DiskExists": true,
  "DVDCount": 1,
  "DVDPaths": [""],
  "CheckpointCount": 1,
  "Checkpoints": [{
    "Name": "A7-Clean-Win11-Offline-Baseline",
    "Id": "b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f",
    "CreationTime": "/Date(1793233980032)/"
  }],
  "ExpectedCheckpointCount": 1,
  "StartupMemoryGiB": 4,
  "DynamicMemoryEnabled": false,
  "SecureBoot": "On",
  "VTPMEnabled": true,
  "CheckpointType": "Standard",
  "AutomaticCheckpointsEnabled": false,
  "OldVMState": "Off",
  "OldVMCheckpointCount": 1,
  "OldVMCheckpointIds": ["ab477f2d-9128-49e1-925b-4986a78e5d5b"],
  "OldVMConnectedSwitchCount": 0
}</escape>

最终结论已更新：A.7.44 检查点已创建并通过独立只读核验。检查点名 A7-Clean-Win11-Offline-Baseline，ID b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f；VM Off、零网卡、DVD 已弹出、单个 AVHDX 存在、4GiB 固定内存、Secure Boot On、vTPM True、Standard checkpoint、自动检查点关闭；原 CNG-WFP-Lab Off，原 Before-WFP-Lab ID ab477f2d-9128-49e1-925b-4986a78e5d5b 保持不变。

此前 A.7.44R2 的最终核验中止具体谓词未被逐项打印，因此不能回溯确定究竟哪项比较失败；但随后独立读回明确证明 checkpoint 已存在且满足关键要求。当前磁盘路径指向 Hyper-V 创建检查点后使用的差分盘 .avhdx，这是正常现象，严禁手动删除、改名或替换 AVHDX。下一步见 A.7.46 checkpoint 恢复演练。

状态：A744_CLEAN_CHECKPOINT_VERIFIED=True；RESTORE_DRILL_NOT_RUN；WFP_NOT_RUN；PRODUCTION_NO_GO。
