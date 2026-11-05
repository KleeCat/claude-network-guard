# Security5157 V2：固定历史窗口的独立只读诊断准备

2026-11-05。本入口仅为解决独立TCP实验037及后续只读038的首次ReadEvent异常提供另一份诊断。准确d17adcf的21项CI通过后，首次实际056在Guest源码暂存时因缺少父目录失败，尚未进入reader；[原始失败及收尾记录](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-FIRST-ACTUAL-RESULT-2026-11-05.md)已保留。父目录修复后的准确79092f5及21项CI143通过，新的[057完整读取记录](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)已取得两条历史XML，Root与独立原件复核均通过。旧037/038、原reader、相关器和既有判定全部保留；生产NO_GO、PR Draft、main未合并。

## 原始问题与新窗口

037的冻结reader在首次ReadEvent约447ms抛异常；038在同一历史窗口的单次只读补读中约420ms抛异常。二者Complete/Exhausted均false，Records为空，冻结相关器的两项结论均为Unavailable/READER_UNAVAILABLE。它们没有证明完整零事件，异常文字也不能直接补成原生错误码1460。

V2只读取原037的同一窗口：FILETIME字符串`134383241287479678`至`134383241289915855`，对应UTC `2026-11-05T03:48:48.7479678Z`至`2026-11-05T03:48:48.9915855Z`，端点包含。查询为Security/LogName、EventID5157、准确XPath、正向读取、TolerateQueryErrors=false；只创建一个reader，只观察实际BatchSize而不赋值，不启用审计、不生成流量或事件、不重跑Native或WFP实验。

每次ReadEvent的请求超时为`min(2000ms, 剩余软件预算)`，总观察预算3000ms，最多64次尝试/64条记录，单条渲染XML32768 bytes、总XML524288 bytes。第一次异常立即停止，不重试，也不伪造null或耗尽。公开NativeErrorCode不存在时保留不可用；不从HResult、中文或英文异常文字推导原生错误码。

## 保存字节与完成语义

Guest将每次ToXml渲染后的字符串编码为严格UTF8无BOM，用CreateNew写入、关闭、读回、校验长度和SHA256，再把这些实际保存的字节以规范Base64导出。metadata也独立保存及读回。XML有DTD/entity禁止、provider/channel/EventID/准确时间窗、重复身份字段、数字和tuple边界检查；截断前缀不作为完整文档解析。Guest明确报告的malformed字节仅保留为失败诊断。

metadata中的Diagnostic.Complete只覆盖核心读取。独立Finalization使用同一单调时钟，在metadata/XML读回、Base64和主要封装体序列化之后观察；ReaderCompleteAfterExport要求核心完成且ObservedElapsedMs严格小于3000ms。最后固定大小封装、传输、HOST收件及OS原生挂起不在该时间戳覆盖范围，HardDeadline=false。

完整耗尽必须有`ReadAttempts=Records.Count+1`，且阶段严格为Create、BatchSize、每条记录的一组Read/ToXml/Capture/Save/DisposeRecord、最终null Read、DisposeReader。每条连续文件名、描述符、长度、SHA256和实际导出文件一一绑定。独立审查曾发现删除记录/XML文件或遗漏/重排阶段后仍可伪装完整空窗的问题，现已修复：原五个误接收变体均拒绝。真实早期失败、清理失败和预算越界仍可保留DiagnosticEvidenceRecorded=true，但ReaderComplete=false、Availability=Unavailable。

HOST保存两层原始字符串：唯一PSDirect返回的外层dispatch JSON在任何解析前保存；其中内层Guest export JSON原字符串在envelope解析前保存。编码标签明确为HOST对返回字符串的UTF8编码。Base64中的Guest已保存XML/metadata字节经过独立校验、CreateNew落盘和再次读回，不将JSON重新序列化结果称为Guest磁盘原始字节。

## HOST边界与历史闭包

默认执行、导入和无显式开关调用均无OS动作。固定入口只接受闭合operation，绑定准确VM `4fd64c9b-5e10-401a-a834-d3996200e315`、SID、源码revision、HOST/Guest/request/source manifest/history manifest。所有文件在启动前验证bytes/SHA256、拒绝reparse祖先、持有只读pin，结束后再校验。历史闭包草稿有59份037/038原件、共987308 bytes，含一份0-byte coordinator.stderr；只有history文件描述符允许0长度，其他来源和operation继续为正长度。

准确VM、零NIC、唯一disk、DVD、原检查点和旧实验VM的隔离检查保持严格。原内存为Startup4294967296、Minimum536870912、Maximum1099511627776、DynamicMemoryEnabled=false、Buffer20、Priority50；临时只改Startup2147483648，确认Off后只恢复Startup，再严格回读全部六项。HOST内部RAM门槛3145728 KiB，外层准入可要求3670016 KiB。

Windows backend启动后等待Heartbeat，软件上限60秒；之后仅一次`Invoke-Command -VMId -Credential -AsJob`覆盖固定源码上传、Guest Process临时Bypass、原始Guest文件入口与导出，软件等待30秒，无持久PSSession和自动重试。057已实际完成该就绪路径及唯一dispatch；这是本次有限观察，不能以纯测试或一次成功证明每次Guest及时可用。独立启动诊断049/050不作为V2或审计恢复演练票据。

Guest事务保留原Process、effective、环境变量及MachinePolicy/UserPolicy/CurrentUser/LocalMachine四个持久scope；managed policy拒绝。只临时改Guest Process，finally还原并核对全部观察，持久scope和HOST策略不写。正常关机job等待45秒；失败或远程工作未知才进入准确VM应急关闭。正常及应急job均必须Completed，再读取job输出；Failed/Stopped不能因VM恰好Off而被忽略，公开JobStateInfo.Reason或不可用状态保留。所有primary/cleanup、Off、六项内存和闭包检查共同约束接受。

## 当前源码与纯验证

| 新实现 | Bytes | SHA256 |
|---|---:|---|
| Guest | 28619 | `8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E` |
| HOST，含shutdown job及Guest父目录准备修正 | 70735 | `6BFB8E1E427789B3D200D32775726D0AA0CB02E64EC151FBE6B37C1238A37BBC` |
| Python独立字节校验器 | 25695 | `FD6CF44ADF75741EEC67866A2B087595EF6CC74DFF61D7EFABCCD79D5F29E3CB` |
| 新source scope，已刷新本次HOST/test pin | 27369 | `514246BF113F11F1A3D884C9D9F8EDDDCFCC4E028124A54B3AE37EFE8B2C0DA4` |
| 新source scope测试 | 17362 | `A8CD9D9B54E0864BCC9CA5454E83602800B94AC75AC81EB6E257862D17BD4330` |

Guest纯断言在WinPS5.1与PowerShell7.6.9各190项通过；HOST数据/策略/目录检查各216项、实际编排FAKE各289项通过，禁止的VM、EventLog、策略等API调用数均0；新增目录检查实际进行了临时文件IO及测试junction操作。Python为26个不同测试方法，分别对两运行时保存的假封装26项通过，无skip；不能累计为52个不同方法。完整phase修复另有18个拒绝子例、14个不完整证据正例，原独立15项mutant重放全部符合预期。实际HOST shutdown callbacks的独立AST反例重放中，两个Completed正常、四个Failed/Stopped拒绝且保留reason和pending job。

原reader仍为17701 bytes / `CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C`；冻结相关器仍为19116 bytes / `BE6C00C9E49185E6ABDB141322EF407DC552742212DA62B78C0F3BE455DF2FE7`。新source scope有44项唯一产品相对路径，含35项字面量冻结旧runtime/scope、3项新runtime、4项纯测试及scope/test自身；外层来源清单另行固定scope/test及workflow字节，避免递归自哈希。31个不同scope测试方法通过，显式检查findings为空，默认不读取源码且passed=false。

d17adcf初版的完整独立源码审查结论为`SOURCE_REVIEW_AND_PURE_SCOPE_PASS`。报告位于`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-source-scope-review-final.md`及相同前缀JSON/pins文件，覆盖该初版的九个新源码和测试文件；本次HOST、testHOST及scope pin修复已完成下文独立源码复核，准确79092f5的CI143及057实际回收另有完整记录。独立审查不提供实际Guest读取或HOST回收证明。HOST XML解析与Python严格验证并非逐项等价；实际回收必须对返回的原始envelope执行固定Python `validate_export`，不能单独采用HOST的ReaderComplete。准确d17adcf的[CI #142](https://github.com/KleeCat/claude-network-guard/actions/runs/41986009187)21项全部通过，055仅RAM准入拒绝；056实际入口在reader前失败。之后准确79092f5的[CI #143](https://github.com/KleeCat/claude-network-guard/actions/runs/41989658730)21项全部通过，新编号057取得RECORDED_COMPLETE；两份结果分别保留，不提升旧失败。

## 056之后的父目录修复

056原始外层dispatch在创建源码reservation时报告路径部分缺失，RawJson与ProcessExecutionPolicy为null；独立原件核对确认尚未进入reader，旧056保持REJECTED。当前HOST新增目录准备callback，只在Guest事实和上传字节校验之后创建并回读普通父目录，前后拒绝reparse祖先，然后继续原CreateNew nonce语义。已有父目录、源码和reservation均不覆盖或删除。实际callback的29项新增临时目录/Windows junction断言及双Shell各216项HOST、289项编排均通过。

新source scope只刷新HOST/testHOST的两个字面量pin，其他来源及算法未变。Root的57个不同Python方法为56项通过、1项未设置保存fixture的可选skip，scope findings为空；Guest/Python本次未改。另存新的实际校验器副本，仅替换HOST及scope两个已审hash，旧BA5原件保留。独立源码/集成复核已通过`PASS_STAGE_PARENT_SOURCE_FIX_REVIEW`：44源码比对仅HOST、testHOST和scope改变，35冻结来源及workflow逐字不变，scope两处pin与新inspector两处pin差异独立重算一致。审核者另在两种PowerShell各完成相同七个真实临时目录场景；junction仅审查源码及实现者日志，没有声称独立重跑。报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-stage-parent-independent-source-phase.md`5465 bytes / `28F76F2EA7544BD2E2CF76F77DE0340F81093DE2A8FE0BAF0AE6BA0EFE7BED22`，机读6791 bytes / `A57B392A6FA895B808EDE325979C2094A6A923EFB1D591D9EA817D2E940CBB02`。修复后已使用新action057、nonce ed96ab42dd6c46dba63d67e2d830e8cf和准确79092f5/CI143完成一次实际读取；RECORDED_COMPLETE、两条XML、951ms核心/1090ms导出观察及正常收尾由Root与独立原件复核通过，详见[057实际结果](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)。056没有重试。

## 外部准入工具与独立反例

外部prepare工具31020 bytes，SHA256 `DB13DCF5F174342D9B2AEF716E9065F38A2AFAA39E7DD5C99CB717871047FC60`；queue工具13706 bytes，SHA256 `88AC66FDB7E750F9AF515FD3131446178710AA4B80E1852B651CFDC7A3D05398`。它们位于当前工作目录的work下，绑定准确已提交44源码及额外workflow，共45项；固定两份contract、59历史原件及唯一0-byte历史stderr均重验。具体package还会固定这两个工具自身的字节，后续修改需重新准备具体包。

prepare默认只读，显式开关独占创建保留reservation及八份输入，没有broker request；input目录只允许准确HOST和GUEST两个普通非链接文件。queue在具体独立报告、准确21项CI、broker六分钟余量和无未完成动作后，先独占保存准入journal，再读取即时RAM。采样时间必须为UTC且0≤age<30秒，在读取后、重建文件/broker状态后、最终原子发布前分别校验。发布前失败保留QueuePublished=false；发布后receipt失败明确保留已发布状态，两者都不能重试同action。

独立复核发现并闭合了原queue仅检查Utc为字符串、以及原prepare接受额外input文件的两处缺口。11项时效场景（含31秒过期、未来、无时区、空/坏字符串、非UTC、30秒边界、29.999秒正例及pending flush后延迟）和五项目录闭包反例全部符合预期；兼容的九个不同纯测试方法通过，发布前/发布后故障留证语义保留。原错误重放及修后结果分开保存。带单引号路径和空历史pin的合成wrapper7495 bytes，在WinPS5.1.26100.9711及PowerShell7.6.9均Parser-only零错误，没有执行wrapper。

独立源码/helper阶段报告`\\wsl.localhost\Ubuntu-24.04\tmp\security5157-v2-admission-independent-source-review.md`，9699 bytes，SHA256 `D5FAAD133970A6738643AA38947ED2043FDD6FEAF1105CA57DBF5DC1863FDD11`；JSON SHA256 `EB607BFEE5918ED70D6DA65D8971753A93A9CA6F0B8FD00D01F14EA4AD01744B`。这些只证明源码、纯模拟和语法边界。具体057 wrapper、准确新HEAD的CI143及实际回收已另行完成验证，各自报告保留在[057实际结果](A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-RECORDED-RESULT-2026-11-05.md)。

## 后续准入与有限解释

既有手动工作流已保留原18项，并增加V2 source contract和两个PowerShell运行时纯检查，共21项。只有准确新HEAD全部成功，原件和来源闭包重放通过、具体包独立复核通过、broker/RAM和一次发布门槛均满足后，Root才能准备并执行全新动作及nonce。实际HOST原件、独立Python校验、恢复和独立原件审核仍是额外门槛。

新结果只能描述较晚读取原历史窗口的有限观察，不改写037/038。没有V1 schema投影、没有调用旧相关器，也没有进程创建身份、scope、no-block、独立Guest磁盘身份、硬期限或生产结论。任何记录完整性、来源、策略恢复或HOST收尾错误均不能提升为完整空窗或Missing。
