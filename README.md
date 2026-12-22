# IP-Guard 3.0 · Claude IP 泄露一键熔断

[**下载 Windows x64 安装包**](https://github.com/NoLimit112172/IP-Guard/releases/download/v3.0.0/IP-Guard-3.0.0-win-x64-Setup.exe)　[版本说明与校验值](https://github.com/NoLimit112172/IP-Guard/releases/tag/v3.0.0)　[部署方法](#部署方法)　[从 2.x 升级](#upgrade)　[卸载](#卸载)

IP-Guard 在 Windows 后台定期比对 Claude、OpenAI、Cloudflare 和国内参考站的出口。面板显示各条探针的延迟、失败范围和恢复进度。遇到可疑情况，可在**熔断中心**或托盘菜单选择 **手动熔断 Claude**。

> **试用前请保存工作。** 熔断会修改系统 hosts，并尝试结束当前用户经身份和路径核验的 Claude Desktop 进程。自动补规则会阻止该程序向非回环地址直连，并阻止其出站 UDP。系统 hosts 会影响这台电脑上的其他用户及使用系统解析的程序。安装和手动操作需要管理员确认。

![IP-Guard 3.0 深色总览，显示四个出口、耗时走势、事件和防火墙状态](docs/panel.png)

本页所有截图均由测试工具用虚构数据离线渲染。安装版只读取本机服务状态，没有演示入口。截图中的 STUN 已开启，用户首次安装时默认关闭。

## 3.0 有哪些变化

- **独立桌面应用和 Windows 服务**。关闭面板后守护仍继续运行，登录后托盘自动启动。面板支持浅色和深色主题，默认隐藏完整 IP。
- **先看失败范围**。总览、网络诊断和统计分析分别显示主探针、备用请求、耗时和失败记录。全探针失败、仅 Claude 失败和实际熔断分开计数。
- **跟随 Claude 更新**。约每 5 分钟复核当前 MSIX 安装路径与 IPv4、IPv6、UDP 规则。已有匹配规则会保留。缺项时先补齐并核验，再清理符合归属条件的旧版 3.0 规则。
- **脱敏诊断**。可复制或保存摘要。剪贴板不可用时可在独立窗口手动复制。提交反馈前请自行检查内容。

## 部署方法

### 安装前检查

| 项目 | 要求 |
| --- | --- |
| 操作系统 | Windows 11 x64，系统目录、Program Files 和 ProgramData 使用 C 盘默认位置。安装包自带 .NET 运行时。 |
| 用户 | 当前登录账户可以用同一个身份确认 UAC，建议单用户电脑。安装时无需登录 GitHub 或输入 Claude 密钥。 |
| Claude | 已安装并注册到当前账户的 Claude Desktop MSIX。仅安装网页端或命令行工具无法通过安装预检。 |
| 代理 | 已启用 Windows 系统代理，使用单个本机 HTTP 代理，地址为 `127.0.0.1`，端口以本机实际值为准。仅有 TUN、PAC、远程代理、带凭据地址和分协议代理列表均不适用。 |
| 防火墙 | Windows 防火墙各配置文件均已启用。需要系统自带的 Windows PowerShell 5.1、Appx 和 NetSecurity 模块。 |

### 安装与确认

1. 下载 [安装程序](https://github.com/NoLimit112172/IP-Guard/releases/download/v3.0.0/IP-Guard-3.0.0-win-x64-Setup.exe) 和 [SHA256SUMS.txt](https://github.com/NoLimit112172/IP-Guard/releases/download/v3.0.0/SHA256SUMS.txt)。在下载目录打开 PowerShell，运行 `Get-FileHash .\IP-Guard-3.0.0-win-x64-Setup.exe -Algorithm SHA256`，核对结果。此社区构建未做代码签名。校验不一致请停止安装。
2. 确认本机代理正常，退出 Claude Desktop。**正常双击安装包**，按需勾选 STUN，选择 **安装并启用保护**，再确认 Windows 提权。不要直接以管理员身份启动安装器。
3. 程序从当前用户读取本机代理并在本机生成配置。它先以服务账户检查代理、出口、DNS、Claude 包身份和防火墙。通过后启动正式服务，再复核或补齐规则。首次核验可能需要几分钟。
4. 从桌面或托盘打开 **IP-Guard 3.0**。确认显示 **Windows 服务、心跳正常、本轮检测通过**，再到 **网络诊断** 检查 Claude 主探针及 IPv4、IPv6、UDP 三项覆盖。若显示待核实，先排查原因，再打开 Claude。

服务名为 `IPGuard3Service`，以 LocalSystem 身份开机启动。程序目录为 `C:\Program Files\IP-Guard-3.0`，状态目录为 `C:\ProgramData\IP-Guard-3.0\state`。面板偏好保存在当前用户的 `%LOCALAPPDATA%\IP-Guard-3.0\UI`。安装不会替你配置代理、导入订阅或切换节点。服务固定使用安装时读取的回环地址。更改端口后需按下方步骤卸载并重新安装。

<a id="upgrade"></a>

### 从 2.x 升级

请保留原安装目录和旧版安装包，先解除熔断并退出旧版面板。使用**原目录中的** `uninstall.cmd` 卸载旧守护，确认旧计划任务已经停止，再按上方步骤安装。交接期间请保持 Claude 关闭。3.0 独立记录历史，旧版配置、日志及统计不会自动导入。不要同时运行两套守护。需要回退时先卸载 3.0，再安装 [2.2.0](https://github.com/NoLimit112172/IP-Guard/releases/tag/v2.2.0)。

## 如何判断检测结果

![网络诊断页，按主备探针和耗时定位失败，核实 DNS、STUN 和防火墙，并生成脱敏报告](docs/diagnostics.png)

| 观察到的情况 | 默认处理 |
| --- | --- |
| 出口不一致、检测到 IPv6 出口、地区不符合内置策略或命中 DNS 风险规则 | 按风险处理，当轮触发熔断。多出口网络也可能触发，需结合实际环境判断。 |
| Claude 主探针缺测或全部探针失败 | 首次等待下个常规周期复检。同一路径连续两轮满足失联条件时熔断。常规周期 60 秒，单轮上限 45 秒。 |
| 关键验证长期过期 | 默认阈值 180 秒，正在进行的检测有有限宽限。 |
| 自动熔断后的恢复 | 失联类至少 45 秒并连续完整通过 2 轮，风险类至少 120 秒并连续完整通过 3 轮。 |
| 手动熔断 | 在熔断中心或托盘手动解除。请先确认网络正常，解除后服务继续检测。 |

<details>
<summary>查看熔断中心的事件与失败轮次</summary>

![熔断中心中一次熔断与多次失败的区别](docs/breaker.png)

</details>

**可选的 STUN 检查**需要默认路径下的 64 位 Node.js、可访问的 Clash Verge / Mihomo 本机控制管道、规则模式、TUN 及可核实的专用 UDP 拒绝规则。仅当本机策略满足检查条件时才调用 Node 探测。服务需要同时观察到匹配此次探测的拒绝记录和完整的 Claude 防火墙覆盖，才显示“已阻断”。单纯超时只能判为未知。开启后未知状态可能影响自动恢复。关闭时没有 UDP 出口检测结论，Claude 防火墙覆盖检查仍运行。

**边界**　探针按周期采样，不能保证在异常连接发生之前阻断。四个出口一致也不能证明所有进程都走相同路径。探针超时不能单独证明 IP 泄露或说明账号异常原因。防火墙规则和结束进程操作针对受支持的 Claude Desktop 包，不能替代浏览器、独立 CLI、虚拟机和其他应用的保护。项目独立开发，与 Anthropic、OpenAI 无隶属关系。

## 隐私与排查

- 网络探测会访问 Claude / Anthropic、OpenAI、Cloudflare、国内参考站及 IP 和 DNS 查询服务，包括 ip.net.coffee 和 ipinfo.io。相关服务会看到请求出口，地理查询可能携带待核实的出口或解析器地址。可选 STUN 使用 Google 的 STUN 端点。
- 本机配置含代理地址和 Windows 用户标识，状态文件可能包含真实 IP。**请勿上传配置、状态目录、hosts 备份、原始日志、代理订阅或未遮挡的截图**。优先分享“网络诊断”内的脱敏报告。
- **安装预检失败**时，先核实系统代理、Claude Desktop 安装方式、防火墙和 DNS。**只有 Claude 异常**时，查看该行的主备结果、延迟及错误分类。**全部失败**时，先检查本机代理及共用网络路径。
- 面板提示心跳异常时，可用只读命令 `Get-Service IPGuard3Service` 查看服务状态。服务未运行时不要假定保护有效。若提示安装完成但防火墙未匹配，请保持 Claude 关闭，核对最新应用路径和已有安全策略。

## 卸载

先解除熔断，在托盘选择 **退出面板（保留后台服务）**。再次正常双击**同一版本安装包**，选择 **卸载 3.0**，确认管理员权限。卸载程序核验安装标记、账户和文件，停止服务并清理归属明确的 3.0 规则及快捷方式。历史数据保留在 `C:\ProgramData\IP-Guard-3.0.backup-*`，请按个人需要管理。若处于熔断或保护异常状态，先恢复正常再卸载，不要直接删除程序目录。

## 从源码构建

在 Windows 11 x64 上安装 .NET 10 SDK 和 PowerShell 7.2 或更高版本。在仓库根目录运行以下命令。首次构建可能从 NuGet 下载运行时包。

```powershell
dotnet run --project app/IPGuard.Tests -c Release
dotnet run --project app/IPGuard.RenderTests -c Release -- --docs docs
pwsh -NoProfile -File ./release.ps1
```

`release.ps1` 会运行离线测试、打包面板与服务、核验安装包内嵌文件并在 `artifacts` 输出安装器和 SHA-256 校验文件。请使用该脚本构建含完整文件的安装包。普通解决方案构建不嵌入安装文件。测试和截图工具独立于正式应用。

**验证范围**　3.0 的服务、托盘与界面已在一台 Windows 11 机器上从旧版切换运行并完成实际巡检。公开安装包经过离线测试和载荷校验，尚未在全新 Windows 环境完成安装、卸载、真实断网和强制熔断的端到端验收。建议先在可恢复环境试用。
