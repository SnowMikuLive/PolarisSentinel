# PolarisSentinel

PolarisSentinel is a network intrusion detection and response prototype for Windows. It captures
inbound traffic with Npcap, extracts 20 features per flow, classifies the flow with a Random Forest
and an Isolation Forest exported to ONNX, passes the result to a policy decision engine, and blocks
the source address or port through Windows Firewall. A web dashboard shows live traffic, alerts,
policies, rules and the offline evaluation of the models.

PolarisSentinel 是一个面向 Windows 的网络入侵检测与响应原型系统。它通过 Npcap 捕获入站流量，
为每条流提取 20 个特征，使用导出为 ONNX 的随机森林和孤立森林模型进行分类，将结果交给策略
决策引擎，并通过 Windows 防火墙封锁来源地址或端口。Web 仪表盘展示实时流量、告警、策略、
规则以及模型的离线评估结果。

The scope is deliberately narrow: inbound traffic only, on one Windows host, with DoS, port scanning
and brute-force login attempts as the target attack types.

项目范围限定为单台 Windows 主机上的入站流量，目标攻击类型包括拒绝服务攻击（DoS）、端口扫描
和暴力登录尝试。

## Requirements

- Windows 10 1607 or later (x64), administrator rights
- .NET 10 SDK to build, or the .NET 10 runtime to run a published folder
- Npcap driver, for packet capture
- SQL Server LocalDB or SQL Server

## 可选的 Rust 抓包

默认使用 C# 抓包。准备 Rust x64 Windows GNU LLVM 工具链后，在 PowerShell 中从项目根目录构建 Windows 发布包。

```powershell
Push-Location worker
cargo +stable-x86_64-pc-windows-gnullvm build --release --locked
Pop-Location
$worker = Join-Path $PWD 'worker\target\release\polaris-worker.exe'
dotnet publish .\PolarisSentinel.Web\PolarisSentinel.Web.csproj -c Release --self-contained false -o .\app-win-x64 "-p:PolarisRustWorkerPath=$worker"
```

将发布目录内 `appsettings.json` 的 `Capture.Engine` 设为 `Shadow` 可对照 Rust 和 C# 的抓包结果，设为 `Rust` 可由 Rust 主采集。主采集进程启动失败或停止响应后，应用自动切回 C#。手动切换模式或在网卡地址变动后刷新 Rust 的地址列表时，重启应用。
