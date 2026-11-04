# V4 拒绝包原始证据修复与重新固定身份

第二次 V4 的第 13 次调用只有 producer 的内部 schema 错误，原 packet 无法恢复。独立 Probe 增加有界原始 fallback，正常协议与严格阻断 oracle 保持原样：拒绝记录仍 exit 3，10060 仍失败，ALL-state 端点检查仍包含 TIME_WAIT。新证据只能解释新调用，不能反向补造旧调用。

## 修复验证

源码提交 `8aac8cc9f96258313526ffcba5a7ff399bc78a5b`。严格 GCC 及独立 ASan/UBSan 各通过 2882 项合成检查；最大宽度原始标量、13 个 stage 全满、8192 字节地址的 fallback 为 1935 字节，地址最多保留 64 字节，记录原长度及截断状态。正常 Parse 拒绝独立 REJECTED 标头，生产者先 flush 再保留原内部错误及 exit 3。没有更改网络步骤或 Assess。

[CI #109](https://github.com/KleeCat/claude-network-guard/actions/runs/41813371048) 七作业全部通过。Ubuntu Python 为 353 + 128 + 149；独立诊断作业另跑 62 项重叠检查，并实际严格编译三个工具、审核七个 COFF 及六个 PE/import 后，只运行三个合成 fixture，Probe 的 2882 项检查通过。V4 作业另跑 56 项重叠检查，两个模式的编译、链接、COFF/PE/import 和编译固定帧审核全部通过，最大保守路径仍为 794400 字节，预留 131072 字节，PE 栈为 1048576 字节；两个云端 V4 输出没有执行。两作业 owned 暂存目录均成功删除。不同层的计数有重叠，不相加为独立测试总数。

WinPS 5.1 本机纯 fixture 的 Guest build 331、Host build 165、V4 Guest 191 项通过。源码 manifest、source-only bundle、V4 闭包及精确库导入 pins 一并更新，历史包和历史返回值未覆盖。

## 新准确 Guest 三工具构建与只读 AppID

新三工具构建 nonce `710dab38675945b199bee3a83613a922` 使用独立 v5 source-only 包，package SHA-256 `62C86EFC94B54626532EE773B09DC20E7CC0888B49C6DF9CF12D55F1DA921FB1`，manifest SHA-256 `102C6CBF79279EA44F1E2152E6E166F8DB934FA8145FDE5ED28BEC90404FEFAB`。三条实际构建命令 exit 0，受监督进程树确认清空，十份原文回传，三个应用 COFF 和三个 PE/import 经独立审核通过。未运行三工具；后置守卫通过，可选编译 helper 原文件不变并释放临时独占读锁，准确零网卡 VM 正常关闭。

| 新 Guest 镜像 | 字节 | SHA-256 |
|---|---:|---|
| Target Probe | 46592 | `FE751BC6E73B1FA93CEAA83C316F862D8095F53EED8CA96874786FA4827E4F31` |
| NonTarget Probe | 46592 | `228751936716D79D2B404CE287BF2C415D36AAE2D1A29B963856557016F43BF0` |
| Endpoint Snapshot | 40448 | `088A5122559E8AD7AC427967D7B42452535B2D14C00A1DAEC99FFCBBC52A9401` |

随后独立只读 AppID 操作成功：只调用两次 `FwpmGetAppIdFromFileName0`，未打开 WFP engine、未改 WFP 或 audit、未运行工具。生成的准确 bindings 为 1441 字节，SHA-256 `777152FD1CC038D83DDFF5B968121372A17980A797BE9A178100F99039BDECC9`，绑定新路径与真实 API 返回值。虚拟机再次正常关闭。

新 V4 BuildOnly nonce `30f385f0b5f8420cab8cf8858c2ec702` 的准备请求已固定为 SHA-256 `EB046D5C5055C8E6A7CDF2FA513D9AB9F973148DDD44DDC9B9A6301C3D595245`，独立源码闭包 manifest `5BDCC79CC120F37FEEA8A54E8509A87024A0C677D00109CBE164A13754626697`。本节仅记录准备，最终构建和运行结果见后续实际证据。

## 准确 V4 新构建

该 BuildOnly 已成功结束：exit 0、Job 清空、四份原文完整，Guest 后置守卫通过，无主错误和清理错误，虚拟机正常关闭。准确新 EXE 为 215040 字节，SHA-256 `238609909ED9ABA007CFA08D5D456DCF45D3112B6EBA3E374CF08C729E183672`；OBJ 为 1269936 字节，SHA-256 `F19377FA43D876A3ECDA05C3FE4AC672DAD644F9EDA74354FD6414AC636F0D8E`。Guest 持久化构建结果 SHA-256 `242F0287B07E5ABFE0CDE8638F8FCC30FB2B207FF10EE2B09021ADAA965B0A45`。

HOST 仅将取回副本当作数据，准确 COFF、PE 防护、同 Guest Winsock 导入解析和固定帧审核通过。保守路径最大 794400、未建模余量 131072、PE 栈 1048576 字节，运行时完整栈上界仍未证明。静态审核收据 SHA-256 `A8F5343F79EB649E2A3BA2D09A45EB3B758860F2736C381360782A6B4EA3FA3F`。

第三次独立 Execute 使用新 nonce `299dd2b89dfb48e9b8d6eeb3ba08965b`，绑定上述请求、入口、镜像、持久化构建结果和静态审核原文；外层实际 finally 的四项 malformed-return 清理构造检查通过。运行结论应以之后实际返回值为准。

## 第三次 V4 实际结果：已定位新的 schema 拒绝原因

本次 stdout 为 53394 字节，SHA-256 `AB487F8BB4EE8A57C0685AFB6BC3C00133CDEF0F96CC6A2B16D04CF72C39D52F`；stderr 为空，两份均完整、无 partial 或截断，逐字节匹配返回 JSON 的 Base64、长度及 hash。仍为 baseline 10、active 3、recovered 0，共 13 次真实调用，前 12 次符合各自预期；active UDP 尚未发生。

第 13 次调用（invocation 12、Target TCP4 127.0.0.1:7899、PID 4836）保留了 1331 字节拒绝输出。CONNECT 返回 -1，立即 WSA error 10035；WAIT_WRITABLE 返回 1；getsockopt(SO_ERROR) 返回 0，SO_ERROR 值为 10013；getsockname 成功，实际本地 tuple 为 `0.0.0.0:49679`、family 4、scope 0。socket 有效，关闭和 WSACleanup 均成功，SEND/RECV 均未执行。该形状准确命中 Assess 对 wildcard 加非零端口的一律拒绝条件。因此，这次 schema 错误已经定位到协议无法表达已分配端口的 pending TCP 拒绝状态。该证据不恢复上一次被丢弃的 packet，不改变 10013 判据，也不证明 filter/PID 归因。

后续修正将只表达这一已观察形状，继续要求完整 stage、family/scope、地址与端口上界、cleanup 和正常成功边界；超时仍不是阻断成功。

listener_ready 四表完整，五个固定端点准确由 listener PID 3356 持有。停止后完整快照有八条 TCP TIME_WAIT，owner_pid 均为 0：IPv4 7898 四条、IPv4 7899 两条、IPv6 7898 两条；两个 UDP 端点均为零。没有 LISTEN 残留，listener exit 0、stopped/job_empty=1、forced=0，各清理错误为 0。按现有 ALL-state 标准，endpoints_released=0 仍准确，未忽略 TIME_WAIT。

动态会话关闭完成且 close_error=0；初始和最终独立观察均完成，六个准确键均 Absent，engine/snapshot/close API 错误为 0。active_to_absence_ms=234 只是本次观察样本。recovered 和 existing-event 观察未运行，没有新的恢复通信或归因证明。

Guest 命令 exit 2，Classification=DIAGNOSTIC_FAILED_CONTAINED、ContainmentVerified=true、TimedOut=false，Guest 前后守卫通过，主错误及清理错误均为空。外层完成证据收集后正常关闭准确 VM，未应急断电；最终 Off、零 NIC，磁盘和检查点身份与前置记录相同，原 VM 仍 Off。action016 的 Succeeded=true 表示受控操作完整返回，不能表示矩阵通过。生产继续 NO_GO。

## 针对实测形状的协议修正

后续修正仅允许完整 pending TCP4、wait-ready、SO_ERROR API 成功且值为 10013 的 wildcard 加已分配端口形状，并交叉要求推导结果为 ApiError / SocketError / SocketOption / 10013。正常成功、UDP、其他 SO_ERROR、直接 CONNECT 拒绝和未观察的 IPv6 变体保持原拒绝规则，fallback 继续可用。缺少阶段、错误源伪造、越界端口、未知地址、scope、时序及清理不完整仍不能作为预期阻断。

严格 GCC 与独立 ASan/UBSan 各通过 2941 项合成检查，包含实测形状往返和上述反例，没有执行网络。此处不把该合成通过写成新一轮真实矩阵通过；还须使用新工具身份、AppID、V4 构建和独立执行进行复验。
