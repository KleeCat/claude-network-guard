# A.7.43 — Windows 11 Guest 完成 OOBE 后的 PowerShell Direct 与零网卡双重核验

**2026-10-28 JST；USER_HOST_EXECUTED / HOST+GUEST_READBACK_PASS；CHECKPOINT_NOT_YET_CREATED；WFP_NOT_RUN；PRODUCTION_NO_GO。**

## 本机原始执行输出（非 CI、非模拟）

用户最初将多行 PowerShell 复制成单行并因语句间缺少分号而收到 ParserError；该次在解析阶段停止，没有执行命令。换成每条语句用分号分隔的一行代码后，用户在宿主机管理员 PowerShell 真正执行了：准确新 VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`；Running/Gen2、固定 4GiB、TPM True、唯一正确的 VHDX 与 HOST 零网卡均通过；原 `CNG-WFP-Lab` Off、唯一 `Before-WFP-Lab` 检查点及无已连接交换机核验通过。

该次还通过 `Get-Credential` + `Invoke-Command -VMId ... -Credential ...` **成功运行 PowerShell Direct**，在**未联网的真实 Windows Guest 内**取得如下输出（已脱敏，不记录 VM 本地账户密码）：

```text
A743_HOST_PREFLIGHT_PASSED=True
libpng warning: iCCP: known incorrect sRGB profile
A743_GUEST_READBACK_BEGIN
{
  "WindowsEdition": "Microsoft Windows 11 专业版",
  "EditionID": "Professional",
  "BuildNumber": "26300",
  "UBR": 9457,
  "GuestPhysicalAdapterCount": 0
}
A743_GUEST_READBACK_END
A743_VM_NETWORK_ADAPTERS=0
A743_VM_STILL_RUNNING=True
A743_NO_CHANGES_PERFORMED=True
```

图形库的 `libpng ... incorrect sRGB profile` 警告不是 Hyper-V/PowerShell Direct 失败的证据；本轮 PowerShell 成功返回所有通过标记和 JSON。注意本轮不检查 guest BitLocker 状态、不证明后续快照恢复成功，也不证明 WFP 实际过滤生效；真实软件 Claude/Clash/WSL 或 HOST 网络均不做改动。

**结论：新独立 Guest 已正常安装 Windows 11 专业版并完成 OOBE；宿主与客户机均报告零网络适配器，PowerShell Direct 无需联网可用；生产 NO-GO。**

## 下一阶段

优先只在该准确新 VM 的 HOST 管理对象上完成 [A.7.44](A744-CLEAN-OFFLINE-CHECKPOINT-PREPARATION-2026-10-28.md)：读回 Guest BitLocker 保护、确认足够的 D 盘可用容量和原 VM 检查点不变；通过后请求 Guest 正常关机、弹出安装 ISO、保留 UEFI Windows Boot Manager 启动项，创建一次名为 `A7-Clean-Win11-Offline-Baseline` 的 Standard 检查点。**在真实输出出现之前 A.7.44 仍 PREPARED，绝不误记创建完成。** 随后的 A.7.45 才进行只含无害标记文件的恢复演练。
