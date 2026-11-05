# Security5157 V2：首次实际入口失败与原件保留

后续修复后的新动作057已完整读取两条历史事件，见[独立057结果](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)。下文保留056及其修复准备时点的失败记录。

2026-11-05。056只读诊断在Guest源码暂存阶段失败，未进入Security5157 reader。最终状态为REJECTED，没有已接受的V2诊断或完整读取结果。VM正常关闭、零网卡、六项内存恢复，HOST清理错误为空。037/038原失败、旧相关器判定、生产NO_GO及PR Draft均保持。

## 准入与准确来源

本次绑定源码提交`d17adcfbca6b8de2ef13d0483b95355509e34e0a`。[CI #142](https://github.com/KleeCat/claude-network-guard/actions/runs/41986009187)为该准确提交的首次手动运行，21项全部成功；云端纯测试及编译审核不证明实际Guest入口能够完成。

055先前仅在发布前被`FRESH_RAM_MARGIN`拒绝，QueuePublished=false。没有055 broker claim、请求发布、VM启动或Guest执行；准入工具未在该错误记录中保存实际RAM数值，不能补写。拒绝journal和原件保留，没有重试055。

056采用新action与nonce `bd9ea82148264fdfb779dcaf644b3bb3`，独立具体包复核通过。包闭包为45项源码/workflow、56项source manifest、59份037/038历史文件共987308 bytes、120项运行时pin及八份输入。Windows PowerShell5.1.26100.9711与PowerShell7.6.9对准确包装脚本均Parser-only零错误。

| 056原件 | Bytes | SHA256 |
|---|---:|---|
| Preparation | 44233 | `684B6EAE8B9E221FF52C6959D7F091F695F7C891C4FD040EB18652989ECA7429` |
| HOST operation | 1937 | `CB26A32BF821181BDEAD8AD5ECC1732ADDF9379B1C676346C2D8310448210B93` |
| Source receipt | 38431 | `059808EBB11E1DBCF545449268468CA320582C5F19D9173FB8FA0A26D79C244B` |
| Wrapper | 37852 | `22A304661E6CAD57E7B24FBD3454D161203A8A884B65F3560C0E8420863DAC9E` |
| 独立具体包报告 | 2200 | `58776D8A56746B51F355E81324B51BA4702B32E743FC4F65B846FA1EB5248538` |

发布前再次核验全部来源、21项CI、broker余量及无未完成动作。Windows实际RAM采样为`2026-11-05T07:33:34.0868366Z`、4048828 KiB，满足3670016 KiB门槛；随后仅发布一次。broker于`07:33:38.0189495Z`认领，最终`07:34:40.3964639Z`记录Succeeded=false、AutomaticRetry=false。

## Guest暂存失败

唯一PSDirect dispatch已返回外层原始JSON字符串并由HOST以UTF8保存。Guest完成前置事实及上传字节检查后，直接以CreateNew打开：

`C:\CDKTemp\CNG-Security5157-Reader-V2-bd9ea82148264fdfb779dcaf644b3bb3-source.reservation`

原始公开错误为找不到该路径的一部分。冻结源码在此之前没有创建`C:\CDKTemp`父目录，失败位置与缺少父目录一致；没有从本地化文字推导原生错误码。按照该准确dispatch的执行顺序，失败先于源码文件写入、Process策略事务及原始Guest reader入口。

外层dispatch保留RawJson=null、SourceUnchanged=false、ProcessExecutionPolicy=null、CleanupErrors=[]。HOST保存该原始外层字符串及policy投影，随后将Guest原错误保留在PrimaryError中。没有内层Guest export原字符串、metadata/XML文件或导出目录。HOST的RawReturnedSaved=false指内层Guest export，不表示外层原始dispatch未留存。

| 056结果原件 | Bytes | SHA256 |
|---|---:|---|
| HOST finished | 4435 | `7FEF454B4EF92637B597C6893CE75046C439F3851E157BF5D4891701B1AC551A` |
| 原始dispatch字符串 | 469 | `2B3A65B0849E5AC7008A918779E2CFDF4791786D38F5E378DFD5CB403F5171AC` |
| Wrapper finished | 855 | `E62950F9FB49FD49D042C6DF7581F6B41E034D225CA65A48216F85FCAEE67A83` |

HOST Export=null、DiagnosticEvidenceRecorded=false、ReaderComplete=false、Availability=Unavailable。Wrapper为REJECTED并保留`S5157V2_WRAPPER_HOST_REQUIRED:RawReturnedSaved`；broker外层为`S5157V2_WRAPPER_REQUIRES_REVIEW`。这三层错误各自保留，没有用外层概括覆盖Guest原始错误。

## 收尾及解释边界

HOST GuardBefore与GuardAfter均为准确VM `4fd64c9b-5e10-401a-a834-d3996200e315`、Off、零NIC，磁盘及检查点一致。启动过程中只临时将Startup从4294967296改为2147483648；最终Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50均与原始配置一致。VmOffConfirmed=true、MemoryRestored=true、EmergencyVmOff=false、SourceClosureUnchanged=true、CleanupErrors=[]。

固定BA5实际校验器对原件返回`S5157V2_ACTUAL_BROKER_FAILED`，没有创建accepted summary。Root另存失败观察摘要`work/security5157-reader-v2-action056-failed-observed-summary.json`，14347 bytes / `887888DF1AEC704B01448639470009200E5F1BC5C0D83A2FB1A8D79811F0B8BC`，绑定24份原件；它仅记录拒绝和收尾事实。

控制目录为`C:\CDKTemp\CNG-Diagnostic-Continuation-6e7a31581af94f80a32ff229b09a3d10`；外部摘要及准入文件位于`\\wsl.localhost\Ubuntu-24.04\home\kleecat\Projects\Codex\2026-11-03\new-chat-2\work`。所有056原件继续保留。独立复核结论为`CONFIRMED_REJECTED_056_NO_READER_RESULT`，验证准确八份输入、两文件目录、15个tag顶层项及59历史原件，记录86项原件/tool字节描述符并在结束时复验一致。报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-actual-independent-056-failure-report.md`为6012 bytes / `FBD69DB82C4FB85BA26CF640392BF0A0CDED2D4DDED5509FC474B3E943B404A8`，机器报告37852 bytes / `6424126ED77C2C92710DAF4FB0504BA39F4F1B7643859F933906103A84BC31AE`。独立检查未重新访问VM或Guest；null策略记录不能作为策略恢复证明，SourceUnchanged=false也不证明源码发生过修改。

本次没有Native/WFP实验重跑、Guest审计写入、HOST审计/网络/Clash改变或自动重试。没有读取完成、完整零事件、Missing、独立Guest磁盘身份、进程身份、no-block、硬期限或生产证明。父目录准备修复及其后新action的结果必须另行记录，不能将056改成成功。


## 父目录准备修复与新的验证门槛

修正后的HOST在完成同一Guest身份、环境事实和上传字节校验后，检查暂存路径祖先，拒绝文件形式的父路径，并创建、回读普通父目录；之后再次检查reparse祖先，才以CreateNew保留新nonce和创建源码目录。已有共享目录及其中内容保持，不删除冲突目录、不覆盖reservation或源码。原始Guest文件入口、唯一PSDirect、Process临时策略事务、reader及其三秒软件预算均未改变。

当前修复HOST70735 bytes / `6BFB8E1E427789B3D200D32775726D0AA0CB02E64EC151FBE6B37C1238A37BBC`，HOST测试30444 bytes / `3C2C3B6FA739AF5CF7F85B189E62B7C74A14F52464C1870DB945CB1F00D89A30`。scope只刷新这两个既有pin，27369 bytes / `514246BF113F11F1A3D884C9D9F8EDDDCFCC4E028124A54B3AE37EFE8B2C0DA4`；其余35份冻结旧runtime/scope、Guest、Python校验器和测试均未改。

测试直接从实际dispatch AST抽取原始目录callback，在唯一临时目录执行。新增29项断言覆盖缺失/已存在父目录、已有内容、文件形式父路径、源码目录/文件冲突、reservation冲突，以及真实Windows junction作为父目录、祖先或源码路径的拒绝；拒绝时核对目标没有新增内容。Windows PowerShell5.1与PowerShell7.6.9各HOST216项、编排289项通过，禁止的VM、EventLog、策略等命令调用数均0。临时目录与测试junction已清理。

Root重跑31项scope与26项evidence，共57个不同方法，56项通过、1项可选保存fixture校验未设置而skip；未将两种PowerShell重复执行相加为不同场景。scope实际检查findings为空。旧BA5 inspector继续保留供056原件复核；新增`work/inspect-security5157-reader-v2-stage-parent-fixed.py`36574 bytes / `B85F53CC45F32F596AAA61900EB0BB57D0D0E97D52A6C4ADC578943C104FC6EA`，只替换HOST及scope两个已审SHA256字面量，原校验算法逐字不变。

独立源码/集成复核已通过`PASS_STAGE_PARENT_SOURCE_FIX_REVIEW`：44源码比对仅HOST、testHOST和scope改变，35冻结来源及workflow逐字不变，scope两处pin与新inspector两处pin差异独立重算一致。审核者另在两种PowerShell各完成相同七个真实临时目录场景；junction仅审查源码及实现者日志，没有声称独立重跑。报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-stage-parent-independent-source-phase.md`5465 bytes / `28F76F2EA7544BD2E2CF76F77DE0340F81093DE2A8FE0BAF0AE6BA0EFE7BED22`，机读6791 bytes / `A57B392A6FA895B808EDE325979C2094A6A923EFB1D591D9EA817D2E940CBB02`。新提交21项CI及新编号具体包/实际读取仍是后续门槛。在该修复源码归档时尚无修复后实际Guest成功证据；之后057结果单独记录，禁止重试056或用纯测试接受旧样本。
