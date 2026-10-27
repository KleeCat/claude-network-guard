# CNG A.3.3 — Clash Verge / Mihomo 当前规则与连接观察（只读）

**观察日期：** 2026-10-27 JST  
**信息来源：** 用户发送的代理组、连接、规则搜索及编辑器截图，以及用户对 MATCH 兜底目标的口头说明。未读取完整 Clash 配置文件或代理凭据；**没有修改任何规则、节点、代理模式或宿主机设置**。

## 观察事实

1. Clash Verge 当前显示 **Rule（规则）模式**。
2. `ChatGPT/Claude` 是一个专用 Selector 组，截图中列出四个代理节点，**可见候选中没有 DIRECT**；当时选中的是日本代理节点。不能由此推断所有 Claude 流量都必定走该组。
3. 通用 `喵` Selector 中**存在** `DIRECT` 候选，但截图显示当时选中了非 DIRECT 的 HK 代理节点。未观察到当时该组实际选中 DIRECT。
4. 连接页经 `claude` 进程过滤后，可见多条 `claude.exe` 连接：
   - `api.anthropic.com:443`、`claude.ai:443` → `RuleSet(claude)` → `ChatGPT/Claude` → 代理节点；
   - `api.github.com:443` → `DomainKeyword(github)` → `喵` → 代理节点；
   - 日志上报域名 → `Match` → `喵` → 代理节点。
5. 规则搜索与编辑器截图：
   - `RULE-SET,claude,ChatGPT/Claude` 和 `DOMAIN-KEYWORD,claude,ChatGPT/Claude` 均存在；
   - `githubusercontent.com` 的域名后缀和 `github` 关键字规则指向通用 `喵` 组；
   - 编辑器中**确实有**直接指向 `DIRECT` 的其他域名、规则集或网段规则，其中至少部分位于 `RULE-SET,claude` **之前**；
   - 用户明确说明 **MATCH 兜底 → 喵**。连接页也观察到 `Match` 通过 `喵` 代理；但用户截图的过滤搜索没有单独显示末尾 MATCH 的原始规则行。
6. 本地 TCP `127.0.0.1:7898` 的监听者，在前面的 HOST 只读检查中是 `verge-mihomo.exe`。

## 安全结论与不能过度推断之处

- **结论只限于可见连接：** 截图记录中没有看到 `claude.exe` 经 `DIRECT` 出站，Claude API 和网站连接确实进入专用代理组。
- Mihomo 的 `DOMAIN-KEYWORD` / `RULE-SET` 规则主要依赖目标域名或规则集合，而不是自动匹配 `claude.exe` 的进程身份。Claude 访问 GitHub / 日志域名进入 `喵`，正体现这种区别。
- **风险仍未排除**：更早的显式 `DIRECT` 规则、通用 `喵` 组用户可选择的 `DIRECT`、未被捕捉的连接、以及不经过 Mihomo 连接面板的 WSL/辅助程序流量，都可能不受 Claude 专用代理组约束。
- Mihomo 连接记录能证明被记录的规则路由，不能证明同一进程的所有流量都通过 Mihomo；也不证明代理失效或启动阶段不会存在绕行。
- 用户明确表示：**保留有意设置的 DIRECT 规则和 MATCH → 喵**。CNG 不应因实施目标而未经授权修改或删除它们。
- **当前建议：不再反复要求相同截图；把风险转移到未来的独立进程身份、上游代理健康及出站保护设计。**

## 后续设计边界（保持 NO-GO）

- A.4 纯离线模型：[安全策略与故障模拟](A4-FAILSAFE-DESIGN-AND-OFFLINE-TESTS-2026-10-27.md)；
- A.3.1 HOST WSL 状态：[只读网络边界](A31-HOST-NETWORK-OBSERVATION-2026-10-27.md)；
- FIX5 隔离实验：[验证记录](wfp_lab/FIX5-LAB-VALIDATION-2026-10-27.md)。

没有在 HOST 上安装 CNG 防火墙保护；任何新的 WFP writer、WSL firewall 修改或 Claude 修改都仍然未获授权。操作 Claude Desktop/Code/Cowork 本体之前必须先提醒用户正常退出 Claude，并等待其确认。

**技术依据：** [Mihomo routing rules](https://wiki.metacubex.one/en/config/rules/)；[Microsoft WFP ALE](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-)。
