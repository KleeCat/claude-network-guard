# UDP 分阶段证据的解释边界

此记录用于解释独立诊断的 API 返回，不判定尚未取得原文的新调用。历史 V3 只记录最终 10060；前三次 V4 尚未执行 active UDP，不能据此补写历史 UDP 的具体失败阶段。严格 oracle 继续只把完整、相应错误源的 10013 视为预期拒绝；10060 继续失败，生产 NO_GO。

## 微软文档支持的语义

UDP connect 主要设置默认收发对端；ALE_AUTH_CONNECT 对 TCP 的分类点为 connect，对 UDP 则为发往新远端地址/端口的首个 UDP 数据包。因此，UDP connect=0 本身不证明数据已通过 ALE。依据：[connect](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-connect)、[ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers)、[UDP packet flows](https://learn.microsoft.com/en-us/windows/win32/fwp/udp-packet-flows)。

send 返回完整长度描述本机 API 的成功返回，不证明接收方已经收到数据。若实际出现 connect=0、send=16、recv=-1/10060，它仍不足以区分请求未达、回程 ACK 未达、过滤或其他超时原因。这里是依据 API 语义作出的推论；文档没有保证所有 UDP ALE 拒绝都会在同一个 Winsock 调用返回 10013。依据：[send](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-send)。

WSA_FLAG_OVERLAPPED 表示 socket 支持 overlapped I/O，不等于应用正在提交 overlapped 操作。WSASend 在没有 OVERLAPPED 指针及 completion routine 时仍采用 non-overlapped 语义，当前 Probe 使用普通同步 send/recv。WSASocket 文档还要求该 flag 存在，SO_RCVTIMEO/SO_SNDTIMEO 才能正常生效；不应删除该 flag 来猜测修复超时。依据：[WSASocketW](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsasocketw)、[WSASend](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsasend)。

FWPM_NET_EVENT_CLASSIFY_DROP2 可提供 filterId、layerId、方向和 loopback 标志，HEADER2 可提供时间、AppID、地址、端口和协议，但没有 processId。准确元数据匹配可补充过滤分类证据，不能单独证明 PID/创建时间归因；没有记录也不能证明没有阻断，特别是采集未启用或枚举不完整时。依据：[CLASSIFY_DROP2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)、[NET_EVENT_HEADER2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2)。

## 当前代码中的取证限制

原完整 ActiveEventWindow 只接受 completed 且十项齐全的 active trace。部分阶段失败时，旧 V4 ObserveEvents 会在枚举前直接返回。新版本在完整窗口不可用时，用 PartialActiveEventWindow 严格验证部分阶段时间窗，再走同一既有事件只读路径；完整四项相关器、原矩阵规则和所有 proved=false 保持。此项不包括开启采集、修改审计或 WFP engine 选项。详见[部分阶段窗口修复](A750P0-DIAGNOSTIC-V4-PARTIAL-EVENT-WINDOW-2026-11-04.md)。

截至第六次实际运行使用的 UDP listener 会接收固定 ping 并发送固定 ACK，未按调用保存 peer 地址/临时端口、接收字节及 ACK 发送返回。端点身份和 Probe 的局部 send 返回不能代替 listener 的接收证据。若实际仍有超时，后续有界 listener 元数据可在不增加数据包的前提下补证；ACK sendto 返回成功仍不能代替 Probe 收到匹配 ACK。

新增的[独立 V4 被动监听记录](A750P0-DIAGNOSTIC-UDP-LISTENER-OBSERVATIONS-2026-11-04.md)在原单次收发周围保存有界原文，不增加包或重试。只有稳定、sealed、无错且覆盖准确 Probe 调用时窗的完整快照，才能支持“本次留存中未观察到对应 tuple 的成功 recvfrom”；该结论仍不等于网络丢弃、filter 因果或客户端 PID 归因，也不能改写历史原文。

[第八次实际结果](A750P0-DIAGNOSTIC-V4-EIGHTH-EXECUTION-RESULT-2026-11-04.md)现已取得稳定完整监听留存：十次成功UDP各有唯一recv16/ACKsend15记录，两项Active目标UDP的完整调用时窗被覆盖，但实际tuple无对应成功recvfrom。它补充了读取端观察，仍不证明datagram从未入队、指定filter完整因果或PID；Probe两项recv10060继续严格失败。
