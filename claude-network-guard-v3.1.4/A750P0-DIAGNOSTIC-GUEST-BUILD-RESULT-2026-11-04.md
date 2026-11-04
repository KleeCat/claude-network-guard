# 诊断工具的准确 Guest 构建与静态审核

用户已明确授权持续完成必要构建、诊断、实跑、修复和验证，并要求仅在确需其亲自操作时再询问。最近补充原文为：“我不是说了只要不需要我参与的都不要来问我吗？全都批准！” 后续各操作仍采用独立 nonce 和准确输入身份，失败后先保留证据和判断原因；无需为同一工作范围再次索取批准。

旧源码提案包中的 `NOT_GRANTED` 字段保留其生成时的历史状态，不修改已固定的包。持续授权收据另存 `C:\CDKTemp\CNG-Diagnostic-Operation-22b268f978cc46ebbe520de664c4309b`。第三次实验的失败结论不会被新的授权或构建覆盖，生产仍为 `NO_GO`。

## 已完成的入口与本机验证

- 新 Guest driver 只验证原 11 文本包、复制九份源码并构建三工具；原生挂起创建编译进程，在赋予自有 `KILL_ON_JOB_CLOSE` Job 后恢复；三次构建共用 180 秒预算。固定 MSVC `14.44.35207`、SDK `10.0.26100.0`，父环境不修改，子环境不携带自定义编译变量或凭据。
- 新 Host driver 固定准确 VM、0 NIC、唯一磁盘、检查点和原 VM Off；对固定文件使用 CreateNew 传输并复核哈希。Guest 结果、原始文本和作业诊断先落盘，再作结果判断。等待最多 300 秒；构建树无法确认时直接交还外层，不让 remoting 清理延误准确 VM 应急关闭。
- 原始文本固定十份，每份最多 256 KiB、总共最多 2.5 MiB。静态审核只取三 EXE、三 OBJ、三 imports 和一份同 Guest Winsock exports，每项最多 2 MiB，总计严格小于 8 MiB。新诊断文件只作为 HOST 数据审核，不执行、不发布到 GitHub；Writer 二进制不在导出范围。
- HOST 静态 reviewer 独立核对 nonce、准确文件集、Guest 路径、长度、哈希及总量；全部三个应用 COFF 先通过，随后才检查对应三个 PE 和导入。固定别名只转换已经核对的 dumpbin 目标头，导入内容原样交给既有审核器。链接产生的终止导入仍不构成“最终映像没有该能力”或具体 CRT 调用者的证明。
- Windows PowerShell 5.1 已通过 Guest **207** 项及 Host **160** 项纯 fixture/mock 检查；另有惰性本机进程的正常退出和超时 Job 回收检查。Python 静态导出绑定 **14** 项通过。没有在这些测试中访问实际 Guest、运行诊断工具或修改 WFP。
- 独立诊断 sequencing core 使用 4096 字节固定 Probe 记录、新协议严格审核和独立错误保留；不修改旧 V3。GCC 严格 C++17 及 ASan/UBSan 各通过 16901 项构造断言，其中包括逐字节原文回读，不能当作独立场景总数。人工 CI 增加 MSVC 严格构建、导入审核和这一纯构造程序；实际诊断候选尚待集成和准确产物绑定。
- 人工 CI 继续测试 PowerShell 5.1 和 7 的两个入口，工作流不会访问真实 VM。

## 准确输入及执行边界

源码包仍为 `C:\CDKTemp\CNG-A750P0-Diagnostic-Source-Proposal-20261104-v4`，索引 SHA-256 为 `013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17`，九源审核 SHA 为 `94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A`。

准确 VM UUID 为 `4fd64c9b-5e10-401a-a834-d3996200e315`。本次先构建三工具并记录实际产物；不执行三个工具、不启动 listener、不查询端点表、不写 WFP 或审计。正常结束关闭准确 VM，构建树无法确认或正常关机失败时仅对准确 VM 应急关闭。新 Guest EXE/OBJ 留在新 nonce 所属目录，原有 Probe、运行包及结果不覆盖。

本地控制进程只在内存保存一次输入的 Guest 凭据，后续同一持续授权工作复用该对象；不保存密码、凭据文件或日志中的凭据内容。控制进程退出时释放凭据。

## 实际结果

首次操作 nonce `08a00f022f704d7696e2db73531eae7c` 在 17:45 JST 准确启动 0 NIC Guest，但 PowerShell Direct 会话失败，未进入 Guest 预检、传输或编译。HOST 当时只记录了“出现 Windows PowerShell 无法处理的错误。远程会话可能已终止。”，不能从这段通用信息判断凭据错误或精确根因。外层正常关机，最终准确 VM Off、0 NIC、磁盘及检查点未变。

随后单独进行只读会话诊断：等到心跳正常，再等待 30 秒启动就绪，同一份内存凭据完成了 Direct 调用。实际核对 `DESKTOP-PKUS0NG`、管理员、build 26300、PowerShell `5.1.26100.9444`、物理 NIC 0；会话及心跳集成服务 Running，WinRM Stopped。没有为此启动 WinRM 或修改服务、网络、审计。诊断后正常关机。这说明该次等待后的 Direct 调用可用，不能倒推首次通用错误的唯一原因。

第二次构建 nonce `eb5adc6776dd4589af3a6d6d25a1fd39` 在心跳和启动就绪检查后进入 Guest。Target 编译、链接及 dumpbin 的入口进程 exit 0，但自有 Job 在三秒回收观察后仍有子进程，驱动以 `DIAGNOSTIC_BUILD_DESCENDANTS_REMAIN` 停止，后两个工具未构建。随后对确切 Job 执行终止并确认空，`ContainmentVerified=True`，Guest cleanup 错误为空；准确 VM 正常关机，没有应急断电。

已产生的 Target stdout、stderr 和 imports 原始字节已经回传并在 HOST 校验落盘；未运行的两组输出及 exports 明确为 Missing，完整十文件留存检查未通过，因此整体仍失败。没有执行诊断 EXE，没有端点查询、WFP 或审计变更。旧入口没有记录残留进程 PID/映像，不能直接将其归因为 conhost、编译服务或其他进程。后续修正将先保留准确 Job 成员的受界身份，继续保留残留即失败及确切 Job 回收规则。

HOST 已补充受界的阶段、错误类型、HResult、FullyQualifiedErrorId 和最多四级异常链，覆盖尚未建立 remote Job 的失败；不序列化凭据、TargetObject、InvocationInfo 或任意异常 Data。新增本机检查后，Host 纯测试为 **165** 项通过。该新版诊断留存尚未在 Guest 操作中使用，前两次不可修改的实际输入仍保留原 SHA。

## CI #101 及 PowerShell 7 夹具修正

[CI #101](https://github.com/KleeCat/claude-network-guard/actions/runs/41801668067) 的静态、native、诊断工具、Writer 对象和链接五作业通过；只读作业中 WinPS 5.1 的 Guest 207/Host 160 项和 PowerShell 7 的 Guest 207 项通过，但 PS7 Host 在重建精确 package fixture 时以索引哈希不符拒绝。该 fixture 原使用文化相关排序，现改为 `StringComparer.Ordinal` 与 Python 包索引一致，不改变实际包内容或哈希要求。保留失败记录，等待新 CI 对最新 Host 165 项及固定索引复验。

## 编译器 Job 残留诊断修正

后续入口改用 `DETACHED_PROCESS` 创建挂起的编译入口，继续限制继承句柄、先赋予自有 Job 再恢复，不放宽残留即失败规则。若超时或根进程退出后 Job 不空，在执行确切 Job 终止之前采集最多 64 个成员；每个 PID 必须先通过同一仍持有 Job 的归属检查，才读取创建时间及最多 1024 字符映像路径。查询失败、截断及最初错误独立保留，不按映像名终止进程，也不因诊断失败跳过清理。

新版 Guest 纯检查 **331** 项通过，另有三个惰性 Windows 进程场景：正常退出和原始 stdout/stderr 重定向；根进程 exit 0 但后代仍存活时保留失败并回收确切 Job；超时前保留成员并回收确切 Job。故意启动 PowerShell 后代的夹具捕获到 `powershell.exe` 和 `conhost.exe`，这是该夹具证据，不能倒推前一次实际 Guest 构建的残留身份。新版入口尚待独立 nonce 实跑。

[CI #102](https://github.com/KleeCat/claude-network-guard/actions/runs/41803527405) 在 `683d117` 上六作业全部通过，包含 WinPS 5.1 和 PowerShell 7 各 Guest **207**、Host **165** 项。该 CI 对应编译器残留诊断修正之前的源码；不能把新版 **331** 项视作已在 CI #102 运行。

## 后续实际构建与捕获验证

第三次诊断构建 `b985e2bbb61045f1a7e9d89282c2142d` 保存了准确 Job 内的一个残留：`MSVC\14.44.35207\bin\Hostx64\x64\vctip.exe`，PID 5028，创建时间 `134382566309429379`。归属、映像和创建时间查询完整，截断 false。编译入口 exit 0 后仍保持残留失败，确切 Job 终止及正常关机通过。

第四次 `a7f1df56e9ac45b6bafd1826d87ae657` 按微软 Build Tools 文档，在唯一隔离 Guest 保存 `HKLM\SOFTWARE\Wow6432Node\Microsoft\VSCommon\17.0\SQM\OptIn` 原 DWORD 1 后设置为 0，实际回读为 0。但仍观察到同一准确工具目录的 `vctip.exe` 残留；不把退出设置当作进程不会启动的保证。该次失败和回收结果保留。

第五次 `2ea067ef734047b59ed64f58d3a4d0c3` 先恢复原 DWORD 1，再在独立 Guest 会话对确切 `vctip.exe` 持有临时独占只读句柄，未删除、重命名或改写编译器文件。该文件为 335288 字节，SHA-256 `D591358C6AEE4B673562CA3B3A15C250E612708394FE3B44A7A7EDA2470570A5`；构建后同一持有流的 hash/长度一致并释放句柄。三工具全部编译、链接及命令 exit 0，三个 Job 正常清空、无 timeout/cleanup error。但 stdout/stderr 和四份 dumpbin 文本均为 0 字节，Host 以 `A750P0_DIAGNOSTIC_GUEST_ARTIFACT_IDENTITY` 拒绝，未导出静态制品、未执行工具。准确 Guest 正常关机。

后续入口恢复原 `CREATE_NO_WINDOW` 捕获 flags，继续保留受界残留身份采集及全部失败规则。331 项纯检查通过；三个新的惰性 NativeJob 场景验证外部 where.exe 及 stdout/stderr/文件重定向、根 exit 0 后残留失败与回收、超时与回收。新的 flags 和临时 helper 锁组合尚待实际构建结果验证；不得将上次空文本改写为有效证据。

微软参考：[Build Tools 的 VSCEIP registry 设置](https://learn.microsoft.com/en-us/visualstudio/ide/visual-studio-experience-improvement-program?view=visualstudio#registry-settings)。该设置只在 Guest 进行负面诊断，原值已经恢复，Host registry 未修改。

## 第六次实际构建完成

第六次 `4853dfbaf9334919a95e3f0976f34a45` 已于 `2026-11-04T09:19:35Z` 完成：三工具的编译、链接和 dumpbin 命令均 exit 0、自有 Job 清空、十份原文完整。三个应用 COFF 及三个 PE/导入独立检查通过，临时 helper 读锁释放且文件 hash 不变，Guest OptIn 原 DWORD 1 保持，准确 VM 正常关闭。原有失败记录不改写。

之后对两个 Probe 的只读准确 AppID 查询成功，不打开 engine、不修改 WFP、不执行工具；生成真实 bindings 1441 字节，SHA-256 `C336C8691F8631A155C53D29A874A29C835E19BBCB5AC12DF67342FAF3815124`。独立 V4 随后完成准确构建与静态审核，其首次执行发生栈溢出，详见[V4 首次结果](A750P0-DIAGNOSTIC-V4-FIRST-EXECUTION-RESULT-2026-11-04.md)。本三工具构建成功不等于实际网络诊断成功。
