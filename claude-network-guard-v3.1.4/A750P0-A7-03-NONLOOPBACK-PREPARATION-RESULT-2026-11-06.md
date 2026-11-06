# A7-03 非回环环境准备结果 — 2026-11-06

A7-03 维持 `PARTIAL`。[TCP 095 与 UDP 104 的零网卡回环实测](A750P0-IPV4-MAPPED-LOOPBACK-CAUSAL-RESULT-2026-11-06.md)已完成。TCP 映射 `7898` 的 WFP 事件按 IPv4 归类。原三条 IPv4 拒绝条件均未命中该连接，补入精确的 IPv4 TCP `127.0.0.1:7898` 拒绝后，映射和原生 IPv4 均命中同一个 Filter ID。UDP 映射 `7898` 命中原有 IPv4 非 TCP 拒绝。

[非回环计划](A750P0-A7-03-NONLOOPBACK-RUN-PLAN-2026-11-06.md)的两台一次性来宾已创建。Windows 发送端和 Ubuntu 接收端分别使用独立的虚拟磁盘，两个现有实验来宾未被用于此次运行。Ubuntu 接收端创建后保持关机、零网卡，其 Canonical 基础镜像、NoCloud 引导盘和独立证据盘在附接时核对了文件身份。

Windows 发送端在首次部署时进入系统配置阶段，Sysprep 报 `0xC0000098` 并指出 BCD 未标记为系统存储。离线导出并校验 BCD 后补入 `Description\System=1`，确认其余 124 个注册表值相同。前一次失败的系统配置状态在重启后仍停留于安装失败界面。将同一固定 ISO 的 Windows 11 Pro 映像重新部署到该一次性来宾的 Windows 分区后，PowerShell Direct 于 08:35 UTC 成功登录，读回构建号 `26300`、管理员令牌、`IMAGE_STATE_COMPLETE`、OOBE 和 Setup 状态均为 0，宿主和来宾侧网卡数均为 0。

离线工具链布局的 669 个文件已复制到测试盘。工具链验收、发送端构建、接收端采集和[计划中的 36 案](A750P0-A7-03-NONLOOPBACK-RUN-PLAN-2026-11-06.md#36-案与证据)仍需实际结果。当前记录只包含两台来宾的创建回执和 Windows 零网卡启动证据。

本机证据目录为 `C:\CDKTemp\CNG-A703-Nonloopback-20261106`。其中 `sender-offline-setup-review.json` 记录首次失败原因，`sender-bcd-offline-system.json` 记录 BCD 前后哈希和值比较，`sender-image-reapplied.json` 记录重新部署，`sender-boot-ready.json` 和 `sender-reapplied-login.jsonl` 记录成功登录与边界读回。

## 管理窗口结束时的状态

本次管理窗口截至 09:00:42 UTC。第 022 号已认领，Windows 登录和布局预置均有回执，工具链步骤仍未返回结束回执。第 023 号构建和第 024 号清理仍在队列里。已确认的网络边界止于两台新来宾的零网卡准备，私有交换机创建、非回环实测和临时资源清理均待完成。原有回环结果的证据和结论独立成立。
