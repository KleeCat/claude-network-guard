# A7-06 Windows AppID 路径与更新元数据实测 — 2026-11-07

**A7-06 的读取型元数据部分通过，状态为 `READONLY_METADATA_VERIFIED`。** 最终样本 `1192d8c84816481f8e309c2c052972c1` 在 Windows 新建虚构测试目录内完成七次受控执行、九次 AppID 查询和两组实际父子关系。独立回放从原始输出、原始 blob、PE、源码和 Job 读回重新推导结论，七项测试及十四类篡改反例通过，无跳过。

本轮在 HOST 的新建虚构文件上调用读取型 API，没有运行 WFP writer 或打开 WFP Engine，没有修改网络配置、审计、真实 Claude / Cowork / Code 或运行中的代理。它不是隔离 VM 内的 WFP 行为测试，不能升级成真实规则对更新、签名或子进程的覆盖验收；生产保持 `NO_GO`。

## 实测路径身份不等于内容信任

两份生成的 AMD64 / PE32+ EXE 均为 11,776 字节，GUI Subsystem=2，PE 证书目录为空。V1 的 SHA-256 为 `8912c5fd6c40f0521a1099199d68ba286268b95a4d336df380fdc2edb77c6af7`，V2 为 `82e0bc9499302453b1ac88f4180c651d0eda4c7e24553f8175fb9e93d10e41db`。V1 初始复制到 A、B 两个目录，之后仅将 B 原路径替换为 V2。

| 案例 | 实际进程和查询对象 | 观测 |
|---|---|---|
| R01 / R02 | A V1 自查；B V1 自查 | PE 字节完全相同，路径不同，原始 AppID 不同 |
| R03 | A V1 查询 B V1 | 与 B 自查 AppID 完全一致 |
| R04 | A V1 父进程启动 B V1 子进程 | 两者分别自查，分别对应 A、B 的 AppID |
| 更新 | 仅覆盖 B 的测试副本 | B 文件哈希由 V1 变为 V2，A 仍为 V1 |
| R05 / R06 | B V2 自查；A V1 查询 B V2 | B 文件内容已变，原始 AppID 仍与更新前相同；跨进程查询与新自查一致 |
| R07 | A V1 父进程启动 B V2 子进程 | 父、子分别报告 V1 / V2 和各自路径，不能把父版本当成查询目标版本 |

所有 AppID blob 均为 206 字节，严格 UTF-16LE 解码为本次虚构文件的小写设备路径，并包含终止 NUL。A 的 blob SHA-256 为 `5b4cee7e2a6c5c33f1becd25dda7dde5b3645db36bc37ca5da8a61826048a94a`；B 更新前后均为 `72ef8fff93cfea3f9375f4076e33eb921155a19df8fbe3cacb893dbd0da390fd`。独立回放核对完整字节、长度、哈希、解码路径与查询对象，不能只比较一个布尔摘要。

这份样本证明：不同路径不能因为文件哈希相同就当成已被原 AppID 覆盖；同路径 AppID 不变也不能当成内容或发布者仍可信。它没有安装过滤器，因此尚未证明更新后的程序是否仍命中旧规则、父限制是否约束子进程，或实际流量是否被阻止。Microsoft 的 API 文档定义了按文件名取得 AppID 与释放返回内存的接口；本报告的路径 / 内容关系来自本次原生实测。 [FwpmGetAppIdFromFileName0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)

## 进程身份、Job 与清理

每次执行创建一个未命名 KillOnClose Job，保留准确的进程句柄。测试程序在 `GO nonce` 前保持阻塞；外侧必须完成 Job 绑定、精确成员读回、初始成员列表恰好一个、PID 匹配，以及通过原始进程句柄读取实际映像路径和创建时间，才能发送 GO。子进程继承同一 Job，没有 breakaway，子进程也需要单独握手。

| 案例 | 父进程 PID | Job 累计进程数 | 最终活动数 |
|---|---:|---:|---:|
| R01 | 27012 | 1 | 0 |
| R02 | 25472 | 1 | 0 |
| R03 | 23888 | 1 | 0 |
| R04 | 9672 | 2 | 0 |
| R05 | 9344 | 1 | 0 |
| R06 | 12988 | 1 | 0 |
| R07 | 12416 | 2 | 0 |

九个实际进程实例均退出 0，七个 Job 均关闭，无强制终止，stderr 全空。原始父子输出保留准确 PID、子进程启动时间、退出码和 Base64 编码的完整子 stdout / stderr。Job 是本轮测试的生命周期控制，不构成通用敌对进程沙箱或 WFP 继承证据。

运行器记录运行副本已移除，独立外侧同时记录 `runtime` 不存在；归档复制件也无该子目录。历史 Windows 删除事实依赖当时外侧记录，不把复制件缺少目录单独当作历史原生证明。静态源码、生成源码、PE 和原始日志保留。CodeDom 可能使用默认临时编译文件，因此没有声称全部文件写入都局限于 nonce 目录。

宿主 Windows 所采集的网卡、地址、路由、DNS 和 hosts 哈希，以及 WSL IPv4 / IPv6 地址、路由、规则和 hosts / resolv.conf 哈希，前后逐项一致。所有五个执行包文件在运行前后实际重算哈希一致。本轮最终快照未采集 WLAN LinkSpeed，不把信号协商速率当成网络配置；没有宣称抓包证明零网络报文。

## 保留的失败与独立反例

Windows PowerShell 5.1 的真实编译检查先后拒绝了新版 `-CompilerOptions` 参数、将 `CompilerParameters` 与 `OutputAssembly` 混用，以及缺少 `System.dll` 引用。修正为完整 CodeDom 参数对象。三次编译失败与各自源码包保留；当时没有执行 AppID 测试程序。 [Windows PowerShell 5.1 Add-Type](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/add-type?view=powershell-5.1)

ee17 / da17 两轮 R01 的 API 查询成功，但 Job 累计数为 2，严格拒绝。独立私有 CompletionPort 诊断 `4537d839d03543fb85003a44dc6f5d26` 捕获实际新增进程 `C:\WINDOWS\system32\conhost.exe`，并记录两个进程退出及活动数归零。改为 `/target:winexe` 后的独立诊断完成全矩阵，不需要放宽单进程 1 / 父子 2 的计数。最终回放直接读取 PE Subsystem=2，不能只相信编译选项。

555e 样本虽完成九次查询，但独立回放发现 R02–R07 在极早期读取 `MainModule` 产生空值，GO 前身份读回不完整，仍保持拒绝。修正为使用保留进程句柄调用 `QueryFullProcessImageNameW`，初始成员数 / PID / 实际路径或创建时间任一失败都禁止 GO。最终另跑新 nonce 1192 通过，没有修改旧样本。

十四类篡改覆盖 Job 未绑定、父子计数错误、活动进程残留、文件哈希偷换、调用参数错误、子版本错误、虚构清理 / 语义摘要、GO 读回错误 / 错误映像路径、源或 PE 篡改、同步修改原始 blob 及重复回执以指向错误路径，以及宿主 hosts 漂移但摘要仍为 true。另在真实 Windows 验证三种拒绝入口：已有归档目录完全不变；已有 runtime 哨兵保留；错误源码 pin 在创建目录或执行程序前拒绝。

## 归档及剩余条件

原始证据在 `C:\CDKTemp\CNG-A706-AppID-20261107\evidence-1192d8c84816481f8e309c2c052972c1`，该目录内 `evidence` 为回放入口，外侧快照保留于其父目录。失败样本、编译失败、私有 Job 诊断、入口拒绝对照和完整源码也保留于同根目录。[读取夹具与回放](wfp_lab/a706_appid_readonly/README.md)、[原件清单](wfp_lab/a706_appid_readonly/evidence-manifest-1192.json)和[回放结果](wfp_lab/a706_appid_readonly/replay-summary-1192.json)随仓库提交。

签名信任没有调用在线校验；证书目录为空也不证明不存在目录签名。真实应用、SYSTEM 服务、WFP Filter-ID / 网络归因、父子策略继承与更新后的实际规则覆盖仍需独立隔离验证。本轮未启动 VM。管理员会话已过期且宿主内存预检未满足既定 VM 余量要求时，不以宿主安装过滤器替代隔离实验。
