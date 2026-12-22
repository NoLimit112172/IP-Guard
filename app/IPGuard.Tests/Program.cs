using System.Globalization;
using System.Text;
using System.Text.Json;
using IPGuard.Core.IO;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using IPGuard.Engine;
using IPGuard.Service;

namespace IPGuard.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("=== IP-Guard 3.0 离线测试套件 ===");

        RunGroup("1. 数据解析 / BOM / 坏尾 / 缺失 / 单对象数组兼容", TestDataParsingAndResilience);
        RunGroup("2. 日志轮转去重 / 24h & 7d 统计 / P50 & P95", TestRotationAndAnalytics);
        RunGroup("3. 白名单脱敏隐私校验（零敏感值泄露）", TestPrivacyRedaction);
        RunGroup("4. 过期与缺失 / 真实与演示严格隔离 / 侧车路径安全", TestRealVsDemoIsolationAndPathSecurity);
        RunGroup("5. 离线熔断状态机（泄露/连续两轮/分级恢复/手动锁/宽限）", TestRuleEngineStateMachine);
        RunGroup("6. 防火墙补规则规划器（密钥/包校验/回滚/保护修改规则）", TestFirewallRulePlanner);
        RunGroup("7. 离线回放与模拟服务宿主（零真实系统操作）", TestReplayAndSimulatedService);
        BackendCandidateTests.RunAll(RunGroup, Assert);

        Console.WriteLine();
        Console.WriteLine($"测试完成：通过 {_passed} 项，失败 {_failed} 项。");
        return _failed == 0 ? 0 : 1;
    }

    private static void RunGroup(string name, Action body)
    {
        Console.WriteLine($"\n[{name}]");
        try
        {
            body();
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"  [FAIL] 未捕获异常: {ex.Message}");
        }
    }

    private static void Assert(bool condition, string label)
    {
        if (condition)
        {
            _passed++;
            Console.WriteLine($"  [PASS] {label}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"  [FAIL] {label}");
        }
    }

    private static string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ipguard3-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
    }

    private static void TestDataParsingAndResilience()
    {
        var dir = CreateTempDir();
        try
        {
            var now = new DateTimeOffset(2026, 3, 19, 12, 0, 0, TimeSpan.FromHours(8));
            // UTF-8 with BOM + PowerShell single-element non-array probe & reason serialization
            var stateJson = JsonSerializer.Serialize(new
            {
                version = "2.0",
                blocked = false,
                manual = false,
                verdict = "pass",
                route = "proxy",
                enforcement = "clear",
                lastComplete = now.AddSeconds(-20).ToString("o"),
                lastVerified = now.AddSeconds(-20).ToString("o"),
                probes = new { name = "claude", ip = "198.51.100.7", loc = "DE", ok = true, path = "proxy", fallback = false, attempts = 1, elapsedMs = 450, curlExit = 0 },
                dns = new { ts = now.AddSeconds(-30).ToString("o"), enabled = true, status = "ok", servers = "198.51.100.9", bad = Array.Empty<string>() },
                webrtc = new { ts = now.AddSeconds(-40).ToString("o"), enabled = true, status = "blocked", ip = "", note = "clash-reject", rejectVerified = true, firewallVerified = true }
            });
            File.WriteAllText(Path.Combine(dir, "state.json"), stateJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            File.WriteAllText(Path.Combine(dir, "heartbeat.json"), JsonSerializer.Serialize(new { ts = now.AddSeconds(-3).ToString("o"), version = "2.3.1" }), new UTF8Encoding(true));

            // Rounds with BOM + valid line + truncated corrupt tail line
            var r1 = JsonSerializer.Serialize(new
            {
                v = 1, ts = now.AddMinutes(-5).ToString("o"), verdict = "pass", route = "proxy", blocked = false, action = "hold",
                dns = "ok", stun = "blocked", codes = Array.Empty<string>(),
                probes = new[] { new { name = "claude", ok = true, fallback = false, attempts = 1, elapsedMs = 310, curlExit = 0 } }
            });
            File.WriteAllText(Path.Combine(dir, "rounds.jsonl"), r1 + "\n{\"v\":1,\"ts\":\"truncated", new UTF8Encoding(true));

            // Test concurrent FileShare.ReadWrite|Delete reading while another handle holds ReadWrite open
            using var lockStream = new FileStream(Path.Combine(dir, "state.json"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            var snap = GuardStateLoader.LoadReal(dir, DataSourceMode.RealManual, "测试目录", nowOverride: now);

            Assert(snap.State.FileStatus == DataFileStatus.Ok, "兼容 UTF-8 BOM 与并发共享读 (FileShare.ReadWrite|Delete)");
            Assert(snap.State.Probes.Count == 1 && snap.State.Probes[0].Name == "claude", "兼容 PowerShell 单对象而非数组的 probes");
            Assert(snap.State.Dns is not null && snap.State.Dns.ServerCount == 1, "兼容 PowerShell 单字符串 servers");
            Assert(snap.HeartbeatHealth == HeartbeatHealth.Healthy, "新鲜心跳识别为正常");
            Assert(snap.Rounds.Count == 1 && snap.PartialRounds, "rounds.jsonl 跳过坏尾并保留有效行且标记 partial");
            Assert(snap.Firewall.FileStatus == DataFileStatus.Missing && snap.Firewall.Status == "unknown", "缺少 firewall.json 时未知单列且不伪称匹配");
        }
        finally { CleanupDir(dir); }
    }

    private static void TestRotationAndAnalytics()
    {
        var dir = CreateTempDir();
        try
        {
            // Mirrors reference/tests/diagnostics.test.ps1 exact rotation & boundary semantics
            var now = new DateTimeOffset(2026, 3, 19, 12, 0, 0, TimeSpan.FromHours(8));
            File.WriteAllText(Path.Combine(dir, "guard.log.1"), """
2026-03-18 11:57:12 [ERROR] BLOCK: auto GEO: private.node
2026-03-18 11:58:04 [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 TUNNEL_DOWN
2026-03-18 12:00:00 [INFO] UNBLOCK: auto
2026-03-18 12:00:01 [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 CLAUDE_RETRY,TUNNEL_DOWN claudeMiss=1
2026-03-18 12:01:01 [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 TUNNEL_DOWN claudeMiss=2
2026-03-18 12:01:02 [ERROR] BLOCK: auto TUNNEL_DOWN: private.node
""", new UTF8Encoding(true));

            File.WriteAllText(Path.Combine(dir, "guard.log"), """
2026-03-18 12:01:23 [WARN] KILL: 结束进程数 2
2026-03-18 12:01:45 [ERROR] BLOCK: manual MANUAL
2026-03-18 12:02:04 [INFO] UNBLOCK: auto
2026-03-18 12:02:06 [INFO] UNBLOCK: manual
2026-03-18 12:04:00 [INFO] CHECK unknown paths=proxy probes=3/4 okStreak=0 COVERAGE claudeMiss=1 curlExit=35
2026-03-18 12:05:05 [INFO] CHECK pass paths=proxy probes=3/4 okStreak=0 PROBE_FAIL
2026-03-18 12:06:05 [INFO] CHECK unknown paths=unknown probes=0/0 okStreak=0 PROBE_TIMEOUT
2026-03-18 12:08:09 [ERROR] BLOCK: manual MANUAL
2026-03-18 12:16:00 [INFO] UNBLOCK: manual
2026-03-19 10:06:00 [ERROR] BLOCK: auto IP_MISMATCH: token-test https://private.node secret-path
2026-03-19 10:18:30 [INFO] UNBLOCK: auto
2026-03-19 12:01:00 [ERROR] BLOCK: auto TUNNEL_DOWN
""", new UTF8Encoding(true));

            string MakeRound(int agoMin, bool claudeOk, int ms) => JsonSerializer.Serialize(new
            {
                v = 1,
                ts = now.AddMinutes(-agoMin).ToString("o"),
                verdict = claudeOk ? "pass" : "unknown",
                route = "proxy",
                blocked = false,
                action = "hold",
                probes = new object[]
                {
                    new { name = "claude", ok = claudeOk, fallback = false, elapsedMs = ms, attempts = 1, curlExit = claudeOk ? 0 : 35 },
                    new { name = "openai", ok = true, fallback = true, elapsedMs = 25, attempts = 2, curlExit = 0 },
                    new { name = "private.node", ok = true, fallback = false, elapsedMs = 40, attempts = 1 }
                }
            });

            File.WriteAllText(Path.Combine(dir, "rounds.1.jsonl"), MakeRound(1450, true, 23) + "\n" + MakeRound(6, true, 305), new UTF8Encoding(true));
            File.WriteAllText(Path.Combine(dir, "rounds.jsonl"), string.Join("\n",
                MakeRound(4, true, 101),
                MakeRound(2, false, 8000),
                MakeRound(-2, true, 1000),
                "{\"v\":1,\"ts\":\"bad\"",
                MakeRound(1, true, 203)), new UTF8Encoding(true));

            var snap = GuardStateLoader.LoadReal(dir, DataSourceMode.RealManual, "轮转测试", nowOverride: now);
            var s24 = snap.Stats24h;
            var s7d = snap.Stats7d;

            Assert(s24.AutomaticBlocks == 2 && s24.ManualBlocks == 1 && s24.Blocks == 3, "跨 guard.log.1/guard.log 去重熔断计数正确 (auto=2, manual=1, total=3)");
            Assert(s24.Clears == 4, "窗口前已激活熔断的窗口内解除正确计入 clears=4");
            Assert(s24.AllDownChecks == 2 && s24.ClaudeOnlyChecks == 1, "全部失败 (2) 与仅 Claude 单项失败 (1) 精确分离");
            Assert(s7d.Blocks == 4, "7 天窗口包含 24 小时之前的历史熔断事件 (blocks=4)");

            var claudeStat = s24.ProbeStats.First(p => p.Id == "claude");
            var openAiStat = s24.ProbeStats.First(p => p.Id == "openai");
            Assert(claudeStat.PrimaryOk == 3 && claudeStat.TotalRounds == 4, "Claude 24h 时间边界过滤后主探针成功 3/4");
            Assert(claudeStat.MedianMs == 203 && claudeStat.P95Ms == 305, "Claude P50=203ms 与 P95=305ms 精确匹配 2.3.1");
            Assert(claudeStat.TlsErrors == 1, "Claude TLS 握手失败 (curlExit=35) 计数=1");
            Assert(openAiStat.PrimaryOk == 0 && openAiStat.BackupOk == 4 && openAiStat.MultiAttemptRounds == 4, "OpenAI 主备与重试分离统计正确");
        }
        finally { CleanupDir(dir); }
    }

    private static void TestPrivacyRedaction()
    {
        var dir = CreateTempDir();
        try
        {
            var now = new DateTimeOffset(2026, 3, 19, 12, 0, 0, TimeSpan.FromHours(8));
            File.WriteAllText(Path.Combine(dir, "state.json"), JsonSerializer.Serialize(new
            {
                lastComplete = now.ToString("o"),
                blocked = false,
                enforcement = "clear",
                verdict = "pass",
                route = "proxy",
                warnings = new[] { "token-secret-xyz 203.0.113.56 https://private.node/sub" },
                reasons = new[] { "secret-path C:\\Users\\Private\\config.json" },
                address = "2001:db8::7",
                probes = new[] { new { name = "claude", ip = "203.0.113.56", loc = "DE", ok = true, fallback = false, attempts = 1, elapsedMs = 200 } }
            }));
            File.WriteAllText(Path.Combine(dir, "guard.log"),
                "2026-03-19 10:06:00 [ERROR] BLOCK: auto IP_MISMATCH: token-secret-xyz https://private.node C:\\Users\\Private\n");

            var snap = GuardStateLoader.LoadReal(dir, DataSourceMode.RealManual, "隐私测试", nowOverride: now);
            var report = RedactedDiagnosticsBuilder.BuildReport(snap, detailed: true, include7d: true);

            Assert(!RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(report), "白名单脱敏报告不含任何 IPv4/IPv6/URL/Windows 路径");
            Assert(!report.Contains("token-secret-xyz", StringComparison.OrdinalIgnoreCase) &&
                   !report.Contains("private.node", StringComparison.OrdinalIgnoreCase) &&
                   !report.Contains("secret-path", StringComparison.OrdinalIgnoreCase),
                "白名单脱敏报告不泄露任何原始告警/日志/订阅/主机名字符串");
            Assert(report.Contains("出口不一致", StringComparison.Ordinal) && report.Contains("运行模式：离线记录", StringComparison.Ordinal),
                "保留可信中文原因标签与离线来源标识");

            // Regression check: HH:mm timestamps in rounds coverage (e.g. 12-21 16:42 至 12-22 16:42) must NOT false-positive as IPv6!
            var demoReport = RedactedDiagnosticsBuilder.BuildReport(SyntheticDemoGenerator.CreateDemoSnapshot(now), detailed: true, include7d: true);
            Assert(demoReport.Contains("逐轮记录", StringComparison.Ordinal) && !RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(demoReport),
                "含 HH:mm 逐轮时间覆盖的脱敏报告不触发 IPv6 误报");
            Assert(RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern("leaked 2001:db8::7 here") &&
                   RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern("leaked ::1 here") &&
                   RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern("leaked 203.0.113.42 here"),
                "脱敏校验器仍能准确拦截真实 IPv6 (2001:db8::7 / ::1) 与 IPv4 地址");

            // Pending real snapshot must never masquerade as demo data
            var pendingReal = GuardStateLoader.CreatePendingRealSnapshot(dir, DataSourceMode.RealManual, "侧车只读", now);
            Assert(pendingReal.SourceMode == DataSourceMode.RealManual && pendingReal.HealthLevel == GuardHealthLevel.NoData && pendingReal.State.Probes.Count == 0,
                "真实源启动占位快照不含演示数据、不伪称健康");
        }
        finally { CleanupDir(dir); }
    }

    private static void TestRealVsDemoIsolationAndPathSecurity()
    {
        var baseDir = CreateTempDir();
        var emptyStateDir = CreateTempDir();
        try
        {
            var now = new DateTimeOffset(2026, 3, 19, 12, 0, 0, TimeSpan.FromHours(8));

            // The obsolete source picker is a test fixture only.
            var resDefault = SidecarSourceResolver.Resolve(baseDir, new PortableSettings());
            Assert(string.IsNullOrEmpty(resDefault.StateDirectory), "未绑定目录时禁止加载合成数据");

            // 2. Valid sidecar -> resolves RealSidecar
            File.WriteAllText(Path.Combine(baseDir, "preview-source.txt"), emptyStateDir + "\r\n", new UTF8Encoding(true));
            var resSidecar = SidecarSourceResolver.Resolve(baseDir, new PortableSettings());
            Assert(resSidecar.Mode == DataSourceMode.RealManual && resSidecar.StateDirectory == Path.GetFullPath(emptyStateDir),
                "有效 preview-source.txt 自动以只读方式跟随目标 state 目录");

            // 3. Real empty dir MUST NOT mix in demo data or claim healthy!
            var emptySnap = GuardStateLoader.LoadReal(emptyStateDir, DataSourceMode.RealManual, "侧车只读", nowOverride: now);
            Assert(emptySnap.SourceMode == DataSourceMode.RealManual && emptySnap.HealthLevel == GuardHealthLevel.NoData && emptySnap.State.Probes.Count == 0 && emptySnap.Rounds.Count == 0,
                "真实目录缺失文件时绝不混入演示数据、绝不伪称安全");

            // 4. Stale heartbeat + corrupt state.json -> Error/Warning, never Healthy
            File.WriteAllText(Path.Combine(emptyStateDir, "heartbeat.json"), JsonSerializer.Serialize(new { ts = now.AddMinutes(-5).ToString("o") }));
            File.WriteAllText(Path.Combine(emptyStateDir, "state.json"), "{\"blocked\":");
            var corruptSnap = GuardStateLoader.LoadReal(emptyStateDir, DataSourceMode.RealManual, "侧车只读", nowOverride: now);
            Assert(corruptSnap.HeartbeatHealth == HeartbeatHealth.Stale && corruptSnap.HealthLevel == GuardHealthLevel.Error,
                "心跳过期与损坏 state.json 明确报错而非伪称正常");

            // 5. Path traversal / UNC / multi-line sidecar rejected
            Assert(!SafeFileReader.IsSafeAbsoluteDirectoryPath(@"..\relative\state", out _), "拒绝相对路径");
            Assert(!SafeFileReader.IsSafeAbsoluteDirectoryPath(@"\\server\share\state", out _), "拒绝 UNC 路径");
            Assert(!SafeFileReader.IsSafeAbsoluteDirectoryPath(@"C:\foo\..\bar", out _), "拒绝含 .. 路径穿越");
            File.WriteAllText(Path.Combine(baseDir, "preview-source.txt"), emptyStateDir + "\n" + baseDir);
            var badMulti = SidecarSourceResolver.Resolve(baseDir, new PortableSettings());
            Assert(badMulti.Mode == DataSourceMode.RealManual && !string.IsNullOrEmpty(badMulti.SidecarNotice),
                "多行 preview-source.txt 拒绝静默回退演示并给出告警");

            // 6. Real state directory must remain untouched (read-only guarantee)
            var beforeFiles = Directory.GetFiles(emptyStateDir).OrderBy(x => x).ToArray();
            _ = GuardStateLoader.LoadReal(emptyStateDir, DataSourceMode.RealManual, "只读校验", nowOverride: now);
            var afterFiles = Directory.GetFiles(emptyStateDir).OrderBy(x => x).ToArray();
            Assert(beforeFiles.SequenceEqual(afterFiles), "读取真实目录全程严格只读，未创建或改动任何文件");

            // Only a production heartbeat and matching state can enable the installed panel.
            GuardSnapshot Live() => GuardStateLoader.LoadReal(baseDir, DataSourceMode.ProductionService, "本机守护", nowOverride: now);
            void Beat(string mode, int age = 1) => File.WriteAllText(Path.Combine(baseDir, "heartbeat.json"),
                JsonSerializer.Serialize(new { mode, version = "3.0.0", ts = now.AddSeconds(-age), startedAt = now.AddHours(-1) }));
            void State(string verdict, bool blocked = false, string version = "3.0") => File.WriteAllText(Path.Combine(baseDir, "state.json"),
                JsonSerializer.Serialize(new { verdict, version, blocked, lastComplete = now.AddSeconds(-5), route = "proxy" }));
            var pending = Live();
            Assert(!pending.ServiceOnline && pending.State.Probes.Count == 0 && pending.HealthLevel == GuardHealthLevel.NoData,
                "正式状态目录缺失数据时等待服务，不从旧设置加载其他来源");
            Beat("sandbox"); State("pass");
            Assert(!Live().ServiceOnline && Live().HealthLevel != GuardHealthLevel.Healthy, "正式面板拒绝沙盒心跳");
            Beat("production-service", 60);
            Assert(!Live().ServiceOnline && Live().HealthLevel != GuardHealthLevel.Healthy, "正式面板拒绝过期心跳");
            Beat("production-service"); State("pass", version: "2.3.1");
            Assert(!Live().ServiceOnline, "正式面板拒绝旧版状态");
            State("pass");
            var live = Live();
            Assert(live.ServiceOnline && live.HealthLevel == GuardHealthLevel.Healthy, "已核对正式服务状态与心跳");
            Assert(RedactedDiagnosticsBuilder.BuildReport(live).Contains("3.0 Windows 服务", StringComparison.Ordinal), "正式脱敏报告注明服务模式");
            State("fail");
            Assert(Live().HealthLevel == GuardHealthLevel.Warning, "单轮失败且未执行熔断时只显示警告");
            State("fail", blocked: true);
            Assert(Live().HealthLevel == GuardHealthLevel.Blocked, "真实熔断状态单独显示");
        }
        finally
        {
            CleanupDir(baseDir);
            CleanupDir(emptyStateDir);
        }
    }

    private static void TestRuleEngineStateMachine()
    {
        var now = new DateTimeOffset(2026, 3, 19, 12, 0, 0, TimeSpan.FromHours(8));
        var engine = new GuardRuleEngine(new GuardPolicyConfig());

        EngineVerdictInput MakePass(DateTimeOffset t, string? roundId = null, DateTimeOffset? dnsTs = null) => new()
        {
            RoundId = roundId ?? Guid.NewGuid().ToString("N"),
            Timestamp = t,
            Ok = true,
            CriticalOk = true,
            Verdict = "pass",
            Route = "proxy",
            Probes = new[]
            {
                new EngineProbeInput { Name = "claude", Ip = "1.1.1.1", Loc = "SG", Ok = true },
                new EngineProbeInput { Name = "openai", Ip = "1.1.1.1", Loc = "SG", Ok = true }
            },
            Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = dnsTs ?? t, HasServers = true },
            WebRtc = new EngineWebRtcInput { Enabled = true, Status = "protected", Ip = "1.1.1.1", Timestamp = t }
        };

        EngineVerdictInput MakeClaudeMissing(DateTimeOffset t, string route = "proxy", string? roundId = null) => new()
        {
            RoundId = roundId ?? Guid.NewGuid().ToString("N"),
            Timestamp = t,
            Ok = false,
            CriticalOk = false,
            Verdict = "unknown",
            Route = route,
            Warnings = new[] { "PROBE_FAIL: claude", "COVERAGE: 主探针不足，缺失必需项 claude" },
            Probes = new[]
            {
                new EngineProbeInput { Name = "claude", Ok = false, Attempts = 2 },
                new EngineProbeInput { Name = "openai", Ip = "1.1.1.1", Loc = "SG", Ok = true },
                new EngineProbeInput { Name = "cloudflare", Ip = "1.1.1.1", Loc = "SG", Ok = true }
            },
            Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = t, HasServers = true },
            WebRtc = new EngineWebRtcInput { Enabled = true, Status = "protected", Ip = "1.1.1.1", Timestamp = t }
        };

        // 1. Real leak instant block (strict 3-round / 120s recovery)
        var s1 = new EngineState();
        var leak = new EngineVerdictInput
        {
            Timestamp = now, Ok = false, CriticalOk = false, Verdict = "fail", Route = "proxy",
            Problems = new[] { "IP_MISMATCH: 出口不一致" },
            Probes = new[] { new EngineProbeInput { Name = "claude", Ip = "1.1.1.1", Ok = true } }
        };
        Assert(engine.EvaluateRound(s1, leak, now) == GuardDecision.Block && s1.RecoveryGoal == 3, "真实泄露当轮立即熔断且恢复目标=3 轮");

        // 2. Duplicate roundId ignored; 2 distinct Claude misses trigger availability block (goal=2, 45s)
        var s2 = new EngineState();
        var miss1 = MakeClaudeMissing(now, roundId: "r-dup");
        Assert(engine.EvaluateRound(s2, miss1, now) == GuardDecision.Hold && s2.FailStreak == 1, "首次 Claude 缺测不熔断且 failStreak=1");
        Assert(engine.EvaluateRound(s2, miss1, now.AddSeconds(2)) == GuardDecision.Hold && s2.FailStreak == 1, "重复 roundId 不重复累计失败");

        // Route change resets failStreak
        var missOtherRoute = MakeClaudeMissing(now.AddSeconds(10), route: "system");
        Assert(engine.EvaluateRound(s2, missOtherRoute, now.AddSeconds(10)) == GuardDecision.Hold && s2.FailStreak == 1, "切换路由重置 failStreak，不跨路由累计");

        // Second consecutive miss on same route -> Block with availability policy (goal=2, 45s)
        var miss2 = MakeClaudeMissing(now.AddSeconds(22), route: "system");
        Assert(engine.EvaluateRound(s2, miss2, now.AddSeconds(22)) == GuardDecision.Block && s2.RecoveryGoal == 2 && engine.IsAvailabilityBlock(s2),
            "同路由连续 2 轮缺测触发可用性熔断 (goal=2, minBlock=45s)");

        // Simulate block active -> passing before 45s holds; passing 2 rounds after 45s clears
        s2.Blocked = true;
        s2.Since = now.AddSeconds(22);
        Assert(engine.EvaluateRound(s2, MakePass(now.AddSeconds(30)), now.AddSeconds(30)) == GuardDecision.Hold, "未满 45s 最短封禁不解除");
        Assert(engine.EvaluateRound(s2, MakePass(now.AddSeconds(40)), now.AddSeconds(40)) == GuardDecision.Hold, "满 2 轮但仍未满 45s 不解除");
        // Cached old DNS sample during block invalidates pass
        Assert(engine.EvaluateRound(s2, MakePass(now.AddSeconds(70), dnsTs: now.AddSeconds(10)), now.AddSeconds(70)) == GuardDecision.Hold && s2.OkStreak == 0,
            "熔断期间过期 DNS 缓存样本清零 okStreak");
        Assert(engine.EvaluateRound(s2, MakePass(now.AddSeconds(72)), now.AddSeconds(72)) == GuardDecision.Hold && s2.OkStreak == 1, "满 45s 后第 1 轮完整通过");
        Assert(engine.EvaluateRound(s2, MakePass(now.AddSeconds(76)), now.AddSeconds(76)) == GuardDecision.Clear, "满 45s 且连续 2 轮完整通过自动解除");

        // 3. Leak during availability block resets timer & upgrades to strict 120s/3-round (cannot downgrade back to outage)
        var s3 = new EngineState { Blocked = true, Since = now.AddSeconds(-50), Reasons = new List<string> { "CLAUDE_UNREACHABLE: test" } };
        engine.EvaluateRound(s3, leak, now);
        Assert(s3.RecoveryGoal == 3 && !engine.IsAvailabilityBlock(s3) && engine.GetRecoveryPolicy(s3).MinBlockSeconds == 120,
            "可用性熔断期间出现真实泄露立即升级为严格 120s/3 轮策略");

        // 4. Manual lock holds across passing rounds
        var s4 = new EngineState();
        engine.ApplyManualLock(s4, true, now.AddMinutes(-10));
        for (int i = 1; i <= 4; i++)
            Assert(engine.EvaluateRound(s4, MakePass(now.AddSeconds(i * 10)), now.AddSeconds(i * 10)) == GuardDecision.Hold, $"手动锁第 {i} 轮通过仍保持锁定");

        // 5. In-flight grace boundaries
        var s5 = new EngineState
        {
            ActionId = "act-1",
            FailStreak = 1,
            Enforcement = "clear",
            Verdict = "unknown",
            LastVerified = now.AddSeconds(-182),
            Firewall = new EngineFirewallInput { Status = "ok", Timestamp = now.AddSeconds(-30), Ipv4 = true, Ipv6 = true, Udp = true },
            Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = now.AddSeconds(-30), HasServers = true },
            WebRtc = new EngineWebRtcInput { Enabled = true, Status = "blocked", Note = "clash-reject", Ip = "", Timestamp = now.AddSeconds(-30), RejectVerified = true, FirewallVerified = true },
            Warnings = new List<string> { "PROBE_FAIL: claude", "CLAUDE_RETRY: 12s" },
            Probes = new List<EngineProbeInput>
            {
                new() { Name = "openai", Ip = "1.1.1.1", Ok = true },
                new() { Name = "cloudflare", Ip = "1.1.1.1", Ok = true }
            }
        };
        var job = new InFlightProbeJob(now.AddSeconds(-5), 45, "act-1");
        Assert(engine.IsInFlightGraceAllowed(s5, job, now), "单次 Claude 缺测且其他探针/防火墙/辅助均完整时允许有限复检宽限");
        s5.LastVerified = now.AddSeconds(-226);
        Assert(!engine.IsInFlightGraceAllowed(s5, job, now), "超过 staleSec + roundTimeoutSec 硬上限拒绝宽限");
    }

    private static void TestFirewallRulePlanner()
    {
        var key1 = FirewallRulePlanner.ComputeRuleKey(@"C:\Example & Test\IP-Guard", @"C:\Program Files");
        var key2 = FirewallRulePlanner.ComputeRuleKey(@"c:\EXAMPLE & TEST\ip-guard", @"C:\Program Files");
        var workerDir = $@"C:\Program Files\IP-Guard-FW-{key1.ToLowerInvariant()}-{new string('a', 32)}";
        Assert(key1.Length == 24 && key1 == key2 && FirewallRulePlanner.ComputeRuleKey(workerDir, @"C:\Program Files") == key1,
            "防火墙规则命名空间密钥大小写无关且与高权限副本保持一致");

        var store = new Dictionary<string, SimulatedFirewallRule>(StringComparer.Ordinal);
        var pkg = new FirewallPackageTarget("Claude", "Claude_pzs8sxrjxfjjc", "Claude_1.2.3.4_x64__pzs8sxrjxfjjc",
            "1.2.3.4", "pzs8sxrjxfjjc", "Ok", "Store", false,
            @"C:\Program Files\WindowsApps\Claude_1.2.3.4_x64__pzs8sxrjxfjjc", true, false);

        var preview = FirewallRulePlanner.PlanOrSimulateApply(key1, pkg, store, applyToSimulator: false);
        Assert(preview.Success && store.Count == 0 && preview.Actions.Count == 2, "预览模式计划 2 条非回环规则且零写入");

        var applied = FirewallRulePlanner.PlanOrSimulateApply(key1, pkg, store, applyToSimulator: true);
        Assert(applied.Success && store.Count == 2 && applied.CreatedCount == 2, "模拟应用新增 IPv4 + IPv6 两条规则");

        var idempotent = FirewallRulePlanner.PlanOrSimulateApply(key1, pkg, store, applyToSimulator: true);
        Assert(idempotent.Success && idempotent.CreatedCount == 0 && store.Count == 2, "重复执行幂等不重复创建");

        // Rollback on IPv6 activation failure
        var pkg2 = pkg with { Version = "2.0.0.0", PackageFullName = "Claude_2.0.0.0_x64__pzs8sxrjxfjjc", InstallLocation = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc" };
        var failRes = FirewallRulePlanner.PlanOrSimulateApply(key1, pkg2, store, applyToSimulator: true,
            simulateRuleActivationFailure: spec => spec.Family == "6");
        Assert(!failRes.Success && store.Count == 2, "新版本 IPv6 规则未生效时完整回滚本次新增且保留旧规则");

        // Preserve user-modified rule during remove
        var v4Name = $"IPGuard-Desktop-{key1}-1.2.3.4_x64-IPv4";
        store[v4Name].Description = "User Edited";
        var rem = FirewallRulePlanner.SimulateRemoveManaged(key1, store);
        Assert(rem.RemovedCount == 1 && rem.PreservedCount == 1 && store.ContainsKey(v4Name),
            "卸载模拟清理保留用户修改过的规则，仅移除未改动的受管规则");
    }

    private static void TestReplayAndSimulatedService()
    {
        foreach (var (id, _, _) in OfflineReplayRunner.BuiltInScenarios)
        {
            var res = OfflineReplayRunner.RunBuiltInScenario(id);
            Assert(res.Steps.Count > 0, $"内置回放场景 '{id}' 执行成功 ({res.Steps.Count} 步)");
        }

        var demo = SyntheticDemoGenerator.CreateDemoSnapshot();
        var histReplay = OfflineReplayRunner.ReplayHistoryRounds(demo.Rounds, maxRecent: 20);
        Assert(histReplay.Steps.Count == 20, "基于合成 rounds 历史离线回放成功");

        var simExec = new SimulatedGuardExecutor();
        var host = new GuardServiceHost(new GuardRuleEngine(new GuardPolicyConfig()), simExec);
        var now = DateTimeOffset.Now;
        var d = host.TickSimulatedWatchdog(now.AddMinutes(-10), now);
        Assert(d == GuardDecision.Block && simExec.HostsBlocked && simExec.IsSimulationOnly,
            "离线宿主在纯模拟执行器下正确触发过期熔断且零真实系统副作用");
        Assert(host.CurrentState.Blocked && host.CurrentState.Since == now, "过期熔断保留触发时间");
        foreach (var invalid in new[]{null,"","127.0.0.1:0","127.0.0.1:65536","http://user@127.0.0.1:18080",
                     "https://127.0.0.1:18080","127.0.0.1:18080/path","192.0.2.10:18080","127.0.0.1:18080?proxy"})
            Assert(IPGuard.Setup.Deployment.Proxy(invalid)==null, "安装器拒绝不受支持的代理地址");
        var goodProxy = IPGuard.Setup.Deployment.Proxy("127.0.0.1:18080");
        Assert(goodProxy=="http://127.0.0.1:18080","保留本机代理端口");
        foreach (var enabled in new[]{true,false})
        {
            var json = IPGuard.Setup.Deployment.Configuration("S-1-5-21-1-2-3-1001",goodProxy!,enabled);
            var (parsed,error) = IPGuard.Service.Configuration.GuardServiceConfig.ParseFromJson(json,true);
            Assert(parsed!=null && error==null && parsed.Policy.WebRtcEnabled==enabled &&
                parsed.Policy.RetryAfterSec==0 && parsed.Policy.CheckIntervalSec==60 &&
                parsed.AutoFirewallSyncEnabled && parsed.AutoFirewallUdpRuleEnabled &&
                parsed.Policy.ConsecutiveFailures==2 && parsed.ExplicitProxyUri==goodProxy,
                "安装器和真实服务的配置兼容，巡检、复检、STUN 和防火墙设置一致");
        }
    }
}
