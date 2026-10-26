# Claude Network Guard v3.1.2 — 离线 C++ 生命周期模拟与源码修复

**状态：离线原型／源代码包。不是安装器，不是实际防直连工具，不得部署到现用宿主机。**

## 本次变更

1. **修复离线 VM 的 UUID 兼容性**：`UuidCreate()` 返回 `RPC_S_UUID_LOCAL_ONLY` 仍代表机器本地有效 UUID。旧版将其误判为失败；新版接受 `RPC_S_OK`、`RPC_S_UUID_LOCAL_ONLY` 两种返回值，其余返回值继续拒绝。依据 Microsoft UuidCreate 文档。
2. **拒绝未知命令参数**：默认无参数仅展示 dry-run。只有且仅有 `--lab-apply` 被识别为实验命令；其余参数返回 `INVALID_ARGUMENT`、退出码 2，不伪报 dry-run 成功。
3. **新增非 Windows C++ 模拟 API**：`offline_wfp_mock/` 中的替身头文件与函数，仅在 Linux 编译的 ELF 模拟测试程序内使用，不加载 Windows DLL，不调用 WFP，不开启网络连接。
4. **增加 C++ 运行路径验证**：测试默认无操作、错误参数、非 VM、缺少确认、缺少测试程序、动态会话、UUID、4 条规则事务提交、API 失败时 Abort 以及 Close 清理。
5. **保留生产隔离**：没有对 Claude、Clash、Codex 或远程控制程序的任何规则部署代码。旧的 `--lab-apply` 仍是隔离实验专用，**不要运行**。

## 本轮实际执行

- Python `unittest discover -p 'test_*.py'`：**81 项通过**，其中原有 65 项静态／模型检查 + 16 项新增 C++ 模拟执行检查。
- GNU g++：模拟头文件下 C++17 严格警告编译成功，mock 默认 dry-run 正常。
- Clang++：同一非 Windows 模拟构建成功，mock 默认 dry-run 正常。
- 模拟成功场景：记录 `MOCK_TRANSACTION_COMMIT filters=4`，模拟会话结束记录 `cleanup=all`。
- 模拟失败场景：第二个过滤器添加失败与提交失败时触发 `MOCK_TRANSACTION_ABORT`，模拟对象清理。

**特别强调**：`MOCK_TRANSACTION_COMMIT` 与 `cleanup=all` 都是我们自写模拟函数的日志，**并非真实 Windows 的 BFE 或内核 WFP 的日志或证据**；通过这些测试不等于真实系统可以阻断流量。

## 尚未完成

- Windows SDK/MSVC 原生编译：**未进行**。
- Windows WFP 动态会话及真实事务 API：**未在 Windows 上调用**。
- ALE_AUTH_CONNECT_V4/V6 的实际匹配、IPv4/IPv6/UDP、Fake-IP/TUN、规则仲裁：**未实测**。
- 对已有连接、进程更新、非同路径子进程、WSL 以及崩溃恢复：**未实测**。
- 最终网络断线保护、账号及服务条款风险：**无任何保证**。

## 运行离线测试（在普通 Linux 环境，仅限源码测试）

```bash
python3 -m unittest discover -p 'test_*.py' -v
```

这条命令运行 Python 模拟测试，其中 `test_cpp_mock.py` 会使用 `g++` 或 `clang++` 生成 Linux ELF，调用**本包替身接口**检查 C++ 控制流程，不会调用真实 Windows 的 WFP。

`wfp_lab/BUILD-AND-DRYRUN-VM-ONLY.ps1` 仅供以后**新建、专用、隔离的 Windows 测试虚拟机**进行原生构建与默认 dry-run。当前不需要用户执行，也不在现有 Windows11-Dev 或宿主机执行。

## 官方参考

- UUID status: https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-uuidcreate
- WFP dynamic session: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
- WFP transactions: https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- Filter value types: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types
