# WFP API 语义复核（v3.1.4）

## 依据 Microsoft Learn

- `FWPM_FILTER0.flags` 的 `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` 控制过滤动作是否可被后续仲裁覆盖；普通 filter BLOCK 在未设置该 flag 时为 hard block。
  https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
- `FWPM_CONDITION_IP_REMOTE_ADDRESS` 的 IPv4 条件值可使用 `FWP_UINT32`；远程端口使用 `FWP_UINT16`；协议使用 `FWP_UINT8`。
  https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
- `FWPM_SESSION_FLAG_DYNAMIC` 会在 session 结束时清理该 session 添加的 WFP 对象。
  https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0

## 对当前原型的解释

- 三条 IPv4 BLOCK 条件分别匹配“应用身份 + 远端地址不等于 127.0.0.1”、“应用身份 + 远端端口不等于 7898”、“应用身份 + 协议不等于 TCP”。同一 filter 内的条件是 AND，三个 filter 的 BLOCK 效果共同将未被这些规则阻止的候选范围限制到 IPv4/TCP/127.0.0.1:7898，前提是 Windows 实际层条件匹配符合预期。
- IPv6 filter 对测试程序的所有 ALE_AUTH_CONNECT_V6 请求进行 BLOCK。
- 这些规则只作用于 `%TEMP%\CNG-Lab\CNG-LabProbe.exe` 的应用 ID；不保护 Claude 或任何子进程。
- ALE_AUTH_CONNECT 是连接授权层；新连接测试不应被当成既有连接已被终止的证据。
- WFP API/条件数据类型与仲裁语义已对照官方文档审阅，但实际 MSVC 编译、BFE 接受规则、过滤器优先级和真实网络行为仍需在隔离 Windows VM 中验证。
