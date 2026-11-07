# A7-06 路径、更新及父子进程 WFP 隔离实测 — 2026-11-07

**状态为 `PARTIAL_ISOLATED_VERIFIED`。** 样本 `f075f8df6f9e46ce81a1aab8b088376c` 在本轮新建的零网卡 Windows 来宾中完成 24 条 TCP4 回环连接、17 个精确 nonce ACK 和七条唯一关联的 WFP 拒绝。它接续[读取型 AppID 实测](A750P0-A7-06-READONLY-APPID-RESULT-2026-11-07.md)，这次实际安装并读回动态 WFP 规则，验证内容更新和真实父子进程行为。范围是虚构 unsigned EXE 与 `127.0.0.1:17806`；签名信任、真实 Claude/helper、其它协议及生产防护仍未验收。

| 阶段 | 实际连接 | 精确 ACK | 关联 WFP drop |
| --- | ---: | ---: | ---: |
| V1 基线 | 5 | 5 | 0 |
| 仅拦 A，V1 | 5 | 3 | 2 |
| A 同路径更新为 V2，原 A 规则保持 | 5 | 3 | 2 |
| 同时拦 A/B | 4 | 1 | 3 |
| 撤销后的新连接恢复 | 5 | 5 | 0 |

A/B/C 初始为相同 PE 字节、不同路径，实际 AppID 各不相同。A 换入不同哈希的 V2 后，完整 AppID、writer 实例、动态 session 和 A 的 filter ID **67449** 均保持；V2 A 仍由该过滤器拒绝。B 规则 **67450** 在同一会话内新增，未重建 A 规则。这证明所测路径规则继续覆盖同路径内容更新，也说明 AppID 不足以证明文件内容或签名信任没有变化。API 的路径标识定义见 [FwpmGetAppIdFromFileName0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0)。

五组真实父子分支中，父进程先执行自己的连接，再启动另一独立路径的 B 子进程。A 被拒绝时 B 子进程仍取得 ACK；添加 B 的独立 AppID 规则后，B 自身与子进程均得到 `10013`，各有自己的匹配事件。C 在每阶段持续成功，恢复阶段五条新请求全部成功。因此候选防护必须逐路径管理辅助 EXE，不能从父进程被拦推断子路径已覆盖。

19 个私有 Job、24 个 helper 实例和五份父子图均以真实 PID、创建时间、持有句柄读取的映像、版本哈希及原始回执绑定。每个 Job 的 lifetime count 严格为一或二，最终 active=0、terminated-by-job=0 并关闭。原件共 24 份 case 和五份 branch，各 128 字节。七条拒绝逐一核对 AppID、TCP、两端回环地址及端口、实际时间范围、ALE_AUTH_CONNECT_V4、OUT 方向、loopback、FilterID 和 reason 0；五次 Enum2 的 examined 数为 0/2/2/3/0，均完整结束于不足 32 条的末页。

独立内层回放的 **11 项测试全部通过、零跳过，46 类原始证据篡改全部拒绝**；外层三项测试及 18 类边界/传输篡改也全部通过、零跳过。外层还核对创建/启动/凭据清理原件、VM ID、零网卡、来宾零非回环地址和默认路由、五份实际 PE 传输、独立新进程的对象消失与采集选项读回。采集选项原值即为 1，本样本保持 1，不能写成实际执行了 0→1→0。测试最初遇到 Windows 挂载盘与 WSL 临时目录无法硬链接的 EXDEV，已保留失败记录并改用独立文件复制；该问题属于回放测试装置，未重写原始运行证据。

本轮 VM 为 `CNG-A706-Identity-0ac39749`，ID `6ef19826-16bb-4bdd-81d6-12fc3ce69d93`，1792 MiB、Gen2、无网卡/交换机/检查点。ISO 和全新 VHD 的身份在格式化前核验；来宾 BCD 离线修改仅为 `Description\System=1`，159 个节点及其余 124 个值一致。首次启动因内存门槛拒绝一次，原生启动又拒绝一次，均未开机；随后回收符合条件的最小化应用工作集，原门槛保持 3,407,872 KiB。实际原生启动空闲内存为 4,664,156 KiB。没有关闭用户应用。首次初始化和内置更新完成后才运行测试。

原生结束后 VM 已正常关机；精确 WFP session/filter/sublayer 均由独立进程确认消失，原采集选项保持。既有 VM/旧实验 VHD 与交换机读回一致，Windows/WSL 所选地址、路由、规则、DNS 和 hosts 文件前后相同。该新 VM 暂留关机以继续独立固定哈希的 A7-07/A7-11 实验，不能把当前状态写成整个 VM 已删除。HOST 未执行 WFP writer，现用代理配置及节点未调整。

本地证据包为 `C:\CDKTemp\CNG-A706-WFP-20261107`，含 120 个文件；清单 SHA-256 为 `eac4063368efe6374baa816967f8ef5dfffe2fac8a64dbe31a9cbd7fa8c0d982`。源码、独立回放和清单位于 [wfp_lab/a706_identity](wfp_lab/a706_identity/)。原始 stdout SHA 为 `31E993057672CA1AACD4215D89C2A58FF6593FB7A5B1C3CCF55433D608B79957`，29 份回执 ZIP SHA 为 `34DB263CA14ACE281427E6665791CBAE0BCBC0D9F2E2AE685C271E6F3DE0C949`。凭据文件未打包、原始主机网络快照仅保存在本地。生产状态保持 `PRODUCTION_NO_GO`，PR #1 保持草稿。
