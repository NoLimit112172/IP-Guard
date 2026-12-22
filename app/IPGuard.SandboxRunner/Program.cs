using System.Text;
using IPGuard.Core.IO;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Enforcement;
using IPGuard.Service.Persistence;
using IPGuard.Service.Ports;
using IPGuard.Service.Probes;
using IPGuard.Service.Runtime;

namespace IPGuard.SandboxRunner;

/// <summary>
/// Risk-free, physically isolated offline sandbox runner for IP-Guard 3.0 Backend Candidate.
/// - Physically excludes IPGuard.ServiceHost and ALL Windows OS/network/SCM/firewall/process/hosts adapters.
/// - Always creates a unique isolated subdirectory (rejecting UNC/reparse points, never overwriting user files).
/// - Steps simulated clock continuously at 2-second ticks (preserving real >15s sleep detection!).
/// - Demonstrates & asserts: initial pass + 3-rule (IPv4/IPv6/UDP) firewall sync -> Claude Desktop upgrade ->
///   isolated Claude 2-round miss & 45s/2-pass recovery -> confirmed IP_MISMATCH instant block & 120s/3-pass strict recovery ->
///   byte-exact hosts restore -> Core 3.0 read-only & zero-leak privacy validation.
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("==================================================================");
        Console.WriteLine("  IP-Guard 3.0 · 离线模拟沙盒自检（不代表实机保护）");
        Console.WriteLine("==================================================================");
        Console.WriteLine("隔离说明：本程序物理不含任何实机适配器，零网络访问、零提权、零修改真实系统。\n");

        if (!TryCreateUniqueSandboxDirectory(args.Length > 0 ? args[0] : null, out var sandboxRoot, out var dirErr))
        {
            Console.WriteLine($"[FAIL] 沙盒目录安全校验未通过：{dirErr}");
            return 2;
        }

        var stateDir = Path.Combine(sandboxRoot, "state");
        var hostsFile = Path.Combine(sandboxRoot, "sandbox-hosts.txt");
        var hostsBak = Path.Combine(sandboxRoot, "sandbox-hosts.bak");
        const string originalHostsContent = "# Sandbox hosts fixture (no trailing newline)\r\n127.0.0.1 localhost";

        Directory.CreateDirectory(stateDir);
        File.WriteAllText(hostsFile, originalHostsContent, new UTF8Encoding(false));

        var clock = new SandboxClock(new DateTimeOffset(2026, 12, 22, 18, 0, 0, TimeSpan.FromHours(8)));
        const string fakeSid = "S-1-5-21-1000-2000-3000-1001";
        var config = new GuardServiceConfig
        {
            DeploymentMode = "sandbox",
            AllowLiveEnforcement = false,
            StateDirectory = stateDir,
            ProtectedInstallDirectory = Path.Combine(sandboxRoot, "install"),
            TargetUserSid = fakeSid,
            RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy,
            ExplicitProxyUri = "http://127.0.0.1:18080",
            AutoFirewallSyncEnabled = true,
            AutoFirewallUdpRuleEnabled = true,
            CleanupSupersededFirewallRules = true
        };

        var fakeHttp = new SandboxHttpTransport();
        var fakeGeo = new SandboxGeoClient();
        var fakeDns = new SandboxDnsClient(clock);
        var fakeStun = new SandboxStunClient(clock);
        var fakeHosts = new SandboxHostsPort(hostsFile, hostsBak);
        var fakeProc = new SandboxProcessTerminator();
        var fakeFw = new SandboxFirewallPort(fakeSid, "1.2.480.0");
        var fakeNet = new SandboxNetFp();

        var engine = new GuardRuleEngine(config.Policy);
        var store = new GuardStateStore(stateDir);
        var orchestrator = new ProbeOrchestrator(config, clock, new SandboxProxyResolver(), fakeHttp, fakeGeo, fakeDns, fakeStun);
        var enforcement = new EnforcementManager(config, fakeHosts, fakeProc, store, engine);
        var coord = new GuardCoordinator(config, clock, engine, store, orchestrator, enforcement, fakeFw, fakeNet, runtimeModeLabel: "sandbox-trial");

        int passed = 0, failed = 0;
        void Check(string title, bool ok, string detail)
        {
            if (ok) { passed++; Console.WriteLine($"  [PASS] {title} — {detail}"); }
            else { failed++; Console.WriteLine($"  [FAIL] {title} — {detail}"); }
        }

        // Advance simulated time in continuous 2-second ticks (so >15s sleep detector is NEVER tripped!)
        async Task StepSecondsAsync(int totalSeconds, Func<bool>? stopEarlyWhen = null)
        {
            int steps = Math.Max(1, totalSeconds / 2);
            for (int i = 0; i < steps; i++)
            {
                clock.Advance(2);
                await coord.TickAsync(CancellationToken.None);

                // Deterministically wait with bounded timeout for any launched async probe or firewall job to settle
                var deadline = DateTime.UtcNow.AddMilliseconds(400);
                while ((coord.HasInFlightProbe || coord.HasInFlightFirewallJob) && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(10);
                    await coord.TickAsync(CancellationToken.None);
                }

                if (stopEarlyWhen is not null && stopEarlyWhen())
                    return;
            }
        }

        await coord.InitializeAsync(CancellationToken.None);

        // 1. Initial healthy pass + 3-rule (IPv4 + IPv6 + UDP) firewall sync
        await StepSecondsAsync(6, () => coord.State.Verdict == "pass" && coord.LatestFirewall?.Status == "ok");
        Check("1. 初始巡检与三项防火墙规则同步（IPv4/IPv6/UDP）",
            coord.State.Verdict == "pass" && !coord.State.Blocked &&
            coord.LatestFirewall is { Status: "ok", Ipv4: true, Ipv6: true, Udp: true } &&
            fakeFw.Rules.Count == 3,
            $"verdict={coord.State.Verdict}, fw={coord.LatestFirewall?.Status}, 规则数={fakeFw.Rules.Count}");

        // 2. Claude Desktop version upgrade (1.2.480.0 -> 1.2.482.0) — add & verify new 3 rules BEFORE cleaning old 3 rules!
        fakeFw.CurrentVersion = "1.2.482.0";
        await StepSecondsAsync(310, () => coord.LatestFirewall?.Version == "1.2.482.0" && fakeFw.Rules.Count == 3);
        Check("2. Claude Desktop 升级自动先补新规再清旧规（v1.2.480 -> v1.2.482）",
            coord.LatestFirewall is { Status: "ok", Version: "1.2.482.0", Ipv4: true, Ipv6: true, Udp: true } &&
            fakeFw.Rules.Count == 3 && fakeFw.Rules.All(r => r.Name.Contains("1.2.482.0", StringComparison.Ordinal)),
            $"当前审计版本={coord.LatestFirewall?.Version}, 生效规则={fakeFw.Rules.Count}");

        // 3. Isolated Claude 2-round miss -> 12s recheck -> availability block (45s/2 rounds) -> auto recovery
        fakeHttp.Mode = "claude-miss";
        await StepSecondsAsync(80, () => coord.State.Blocked);
        bool availBlocked = coord.State.Blocked && coord.State.RecoveryGoal == 2 && fakeHosts.Inspect().ManagedSectionValid;
        Check("3. 仅 Claude 连续两轮缺测触发可用性熔断（测试专用 12 秒复检，恢复条件 45 秒和 2 轮）",
            availBlocked,
            $"blocked={coord.State.Blocked}, goal={coord.State.RecoveryGoal}, hosts封禁={fakeHosts.Inspect().ManagedSectionValid}");

        fakeHttp.Mode = "blocked-recovery";
        await StepSecondsAsync(70, () => !coord.State.Blocked);
        Check("4. 可用性熔断满 45s 且连续 2 轮恢复探测通过后自动解除",
            !coord.State.Blocked && !fakeHosts.Inspect().ManagedSectionPresent,
            $"blocked={coord.State.Blocked}, hosts已解封={!fakeHosts.Inspect().ManagedSectionPresent}");

        // 5. Confirmed IP_MISMATCH leak -> instant block on same round (120s/3 rounds) + fake Claude kill + hosts lock
        int killsBeforeLeak = fakeProc.KillCalls;
        fakeHttp.Mode = "mismatch";
        await StepSecondsAsync(20, () => coord.State.Blocked);
        bool leakInstantBlocked = coord.State.Blocked && coord.State.RecoveryGoal == 3 &&
                                  coord.State.Reasons.Any(r => r.StartsWith("IP_MISMATCH", StringComparison.Ordinal)) &&
                                  fakeProc.KillCalls > killsBeforeLeak && fakeHosts.Inspect().ManagedSectionValid;
        Check("5. 确认出口不一致 (IP_MISMATCH) 当轮立即熔断并终止模拟 Claude 进程",
            leakInstantBlocked,
            $"blocked={coord.State.Blocked}, goal={coord.State.RecoveryGoal}, kill增量={fakeProc.KillCalls - killsBeforeLeak}");

        // 6. Strict 120s + 3 full passes recovery -> auto unblock + byte-exact hosts restore (no extra CRLF!)
        fakeHttp.Mode = "blocked-recovery";
        // Verify it is STILL blocked at 80s (<120s) even after passing rounds!
        await StepSecondsAsync(80);
        bool stillHeldBefore120s = coord.State.Blocked;
        await StepSecondsAsync(80, () => !coord.State.Blocked);
        // Let 3s post-unblock fresh verification run with normal primary claude.ai
        fakeHttp.Mode = "pass";
        await StepSecondsAsync(10, () => coord.State.Verdict == "pass");
        bool hostsExactRestored = File.ReadAllText(hostsFile, Encoding.UTF8) == originalHostsContent;
        Check("6. 泄露熔断严格满 120s + 3 轮通过才解除，且 hosts 原字节精确还原",
            stillHeldBefore120s && !coord.State.Blocked && hostsExactRestored,
            $"80s时仍锁定={stillHeldBefore120s}, 最终解除={!coord.State.Blocked}, hosts原字节还原={hostsExactRestored}");

        // 7. Logs, rounds, Core 3.0 read-only recognition & zero-leak privacy validation
        var logText = File.Exists(store.LogFilePath) ? File.ReadAllText(store.LogFilePath) : string.Empty;
        var previewSnap = GuardStateLoader.LoadReal(stateDir, DataSourceMode.RealManual, "3.0 沙盒目录", nowOverride: clock.Now);
        var redacted = RedactedDiagnosticsBuilder.BuildReport(previewSnap, detailed: true);
        bool privacyClean = !RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(redacted) &&
                            !RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(logText);
        Check("7. 日志、逐轮记录、3.0 只读 UI 兼容与白名单脱敏洁净度",
            previewSnap.IsV3CandidateBackend && previewSnap.Stats24h.Blocks >= 2 && previewSnap.Stats24h.Clears >= 2 &&
            previewSnap.Rounds.Count >= 6 && privacyClean,
            $"IsV3Candidate={previewSnap.IsV3CandidateBackend}, 熔断={previewSnap.Stats24h.Blocks}, 解除={previewSnap.Stats24h.Clears}, rounds={previewSnap.Rounds.Count}, 脱敏洁净={privacyClean}");

        Console.WriteLine("\n------------------------------------------------------------------");
        Console.WriteLine($"沙盒自检汇总：通过 {passed} 项，失败 {failed} 项（仅模拟演练，绝不代表实机已受保护）");
        Console.WriteLine($"沙盒输出目录：{sandboxRoot}");
        Console.WriteLine("输出只供离线测试。正式面板只读取 Windows 服务状态。");
        return failed == 0 ? 0 : 1;
    }

    private static bool TryCreateUniqueSandboxDirectory(string? baseArg, out string createdDir, out string error)
    {
        createdDir = string.Empty;
        error = string.Empty;

        var baseParent = string.IsNullOrWhiteSpace(baseArg)
            ? Path.Combine(AppContext.BaseDirectory, "sandbox-runs")
            : baseArg.Trim().Trim('"');

        if (baseParent.StartsWith(@"\\", StringComparison.Ordinal) || baseParent.StartsWith("//", StringComparison.Ordinal))
        {
            error = "拒绝使用 UNC 网络路径作为沙盒目录";
            return false;
        }
        if (!Path.IsPathFullyQualified(baseParent) || baseParent.Contains("..", StringComparison.Ordinal))
        {
            error = "沙盒基准路径必须是本地绝对路径且不含路径穿越";
            return false;
        }

        var fullParent = Path.GetFullPath(baseParent);
        if (Directory.Exists(fullParent) && SafeFileReader.HasReparsePointInPath(fullParent))
        {
            error = "沙盒基准路径包含符号链接或重解析点，已拒绝";
            return false;
        }

        Directory.CreateDirectory(fullParent);
        if (SafeFileReader.HasReparsePointInPath(fullParent))
        {
            error = "沙盒目录链包含重解析点，已拒绝";
            return false;
        }

        var unique = Path.Combine(fullParent, $"run-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}"[..28]);
        if (Directory.Exists(unique))
        {
            error = "唯一沙盒目录已存在，拒绝覆盖";
            return false;
        }
        Directory.CreateDirectory(unique);
        createdDir = unique;
        return true;
    }

    private sealed class SandboxClock(DateTimeOffset start) : IClock
    {
        public DateTimeOffset Now { get; private set; } = start;
        public void Advance(double sec) => Now = Now.AddSeconds(sec);
        public Task DelayAsync(TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class SandboxProxyResolver : IProxyPolicyResolver
    {
        public ResolvedRoute Resolve(GuardServiceConfig config) =>
            new(true, "proxy", config.ExplicitProxyUri, true, null);
    }

    private sealed class SandboxHttpTransport : IHttpProbeTransport
    {
        public string Mode { get; set; } = "pass";
        public Task<HttpProbeResponse> SendAsync(HttpProbeRequest req, CancellationToken ct)
        {
            if (Mode == "claude-miss" && req.Url.Contains("claude.ai"))
                return Task.FromResult(new HttpProbeResponse(false, string.Empty, ProbeTransportError.Timeout, 28, 120));

            if (Mode == "blocked-recovery" && req.Url.Contains("claude.ai"))
            {
                if (!req.ClaudePlatformRecovery)
                    return Task.FromResult(new HttpProbeResponse(false, string.Empty, ProbeTransportError.ConnectFailure, 7, 15));
                return Task.FromResult(new HttpProbeResponse(true, "h=claude.ai\nip=1.1.1.1\nloc=DE", ProbeTransportError.None, 0, 190));
            }

            if (Mode == "mismatch" && req.Url.Contains("my.ip.cn"))
                return Task.FromResult(new HttpProbeResponse(true, "您的 IP 是: 8.8.8.8", ProbeTransportError.None, 0, 110));

            if (req.Url.Contains("claude.ai"))
                return Task.FromResult(new HttpProbeResponse(true, "h=claude.ai\nip=1.1.1.1\nloc=DE", ProbeTransportError.None, 0, 210));
            if (req.Url.Contains("my.ip.cn"))
                return Task.FromResult(new HttpProbeResponse(true, "您的 IP 是: 1.1.1.1", ProbeTransportError.None, 0, 240));
            return Task.FromResult(new HttpProbeResponse(true, "h=trace\nip=1.1.1.1\nloc=DE", ProbeTransportError.None, 0, 180));
        }

        public Task<IReadOnlyList<string>> ResolveDohIpv4Async(string host, ResolvedRoute route, int timeoutSec, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<string>>(new[] { "1.1.1.1" });
    }

    private sealed class SandboxGeoClient : IGeoLookupClient
    {
        public Task<GeoLookupResult> LookupSingleAsync(string ip, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new GeoLookupResult(true, "de", "sandbox"));
        public Task<IReadOnlyDictionary<string, GeoLookupResult>> LookupBatchAsync(IReadOnlyList<string> ips, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult<IReadOnlyDictionary<string, GeoLookupResult>>(ips.Distinct().ToDictionary(x => x, _ => new GeoLookupResult(true, "de", "sandbox")));
    }

    private sealed class SandboxDnsClient(IClock clock) : IDnsLeakProbeClient
    {
        public Task<DnsProbeOutcome> CheckAsync(ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new DnsProbeOutcome(clock.Now, true, "ok", new[] { "1.1.1.1" }, Array.Empty<string>(), 0, "ok"));
    }

    private sealed class SandboxStunClient(IClock clock) : IStunProbeClient
    {
        public Task<StunProbeOutcome> CheckAsync(IReadOnlyList<string> expectedHttpIps, Func<CancellationToken, Task<FirewallAuditOutcome>> audit, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new StunProbeOutcome(clock.Now, true, "protected", expectedHttpIps.FirstOrDefault() ?? "1.1.1.1", "maps-to-tunnel-exit", false, false));
    }

    private sealed class SandboxHostsPort(string path, string bak) : IHostsFilePort
    {
        public HostsInspectionResult Inspect(IReadOnlyList<string>? domains = null) =>
            HostsManagedFileEngine.InspectBytes(File.Exists(path) ? File.ReadAllBytes(path) : Array.Empty<byte>(), domains);
        public HostsApplyResult Apply(bool block, IReadOnlyList<string>? domains = null) =>
            HostsManagedFileEngine.ApplyToFile(path, bak, block, domains);
    }

    private sealed class SandboxProcessTerminator : IProcessTerminator
    {
        public int KillCalls { get; private set; }
        public Task<ProcessStopResult> StopVerifiedClaudeProcessesAsync(IReadOnlyList<string> allowedNames, int graceMs, CancellationToken ct)
        {
            KillCalls++;
            return Task.FromResult(new ProcessStopResult(true, 1, 0, null));
        }
    }

    private sealed class SandboxFirewallPort(string sid, string initialVersion) : IFirewallPlatformPort
    {
        public string CurrentVersion { get; set; } = initialVersion;
        public List<FirewallRuleRecord> Rules { get; } = new();

        public Task<IReadOnlyList<InstalledAppxCandidate>> ListClaudePackagesAsync(string targetUserSid, CancellationToken ct)
        {
            var pkgFull = $"Claude_{CurrentVersion}_x64__pzs8sxrjxfjjc";
            return Task.FromResult<IReadOnlyList<InstalledAppxCandidate>>(new[]
            {
                new InstalledAppxCandidate("Claude", "Claude_pzs8sxrjxfjjc", pkgFull, CurrentVersion, "pzs8sxrjxfjjc", "Ok", "Store", false,
                    Path.Combine(@"C:\Program Files\WindowsApps", pkgFull), sid, true, false)
            });
        }

        public Task<(bool Readable, bool AllProfilesEnabled)> CheckFirewallProfilesAsync(CancellationToken ct) => Task.FromResult((true, true));
        public Task<IReadOnlyList<FirewallRuleRecord>> GetActiveRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(Rules.Select(r => r with { IsActiveStore = true }).ToList());
        public Task<IReadOnlyList<FirewallRuleRecord>> GetPersistentRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(Rules.ToList());

        public Task AddPersistentRuleAsync(FirewallRuleSpec s, CancellationToken ct)
        {
            var proto = string.Equals(s.Family, "UDP", StringComparison.OrdinalIgnoreCase) ? "UDP" : "Any";
            Rules.Add(new FirewallRuleRecord(s.Name, s.Name, s.Group, s.DisplayName, s.Description, s.Program,
                "Outbound", "Block", "Any", proto, true, "Any", "Any", "Any", s.RemoteAddresses,
                "Any", "Any", "Any", "NotRequired", "NotRequired", "Any", "Any", "Any", "Block", "", "OK", true, false));
            return Task.CompletedTask;
        }

        public Task RemovePersistentRuleAsync(string ruleName, CancellationToken ct)
        {
            Rules.RemoveAll(r => r.Name == ruleName);
            return Task.CompletedTask;
        }
    }

    private sealed class SandboxNetFp : INetworkFingerprintProvider
    {
        public string GetFingerprint(GuardServiceConfig config) => "sandbox-net-1";
    }
}
