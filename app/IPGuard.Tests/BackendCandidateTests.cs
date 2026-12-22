using System.Net;
using System.Text;
using System.Text.Json;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using IPGuard.Engine;
using IPGuard.Service.Adapters;
using IPGuard.Service.Configuration;
using IPGuard.Service.Enforcement;
using IPGuard.Service.Persistence;
using IPGuard.Service.Ports;
using IPGuard.Service.Probes;
using IPGuard.Service.Runtime;
using IPGuard.Service.Security;

namespace IPGuard.Tests;

internal static class BackendCandidateTests
{
    public static void RunAll(Action<string, Action> runGroup, Action<bool, string> assert)
    {
        runGroup("8. QA-1 Hosts 引擎回归（字节级往返/无尾换行/外部内容保护/并发冲突）", () => TestQa1HostsEngine(assert));
        runGroup("9. QA-1 防火墙同步回归（联合生效/回滚防误删/同名冲突/重复候选/幂等）", () => TestQa1FirewallSync(assert));
        runGroup("10. 纯 C# RFC 8489 STUN 编解码与 Clash 拒绝匹配", () => TestStunProtocol(assert));
        runGroup("11. QA.md 真实调度器时序/紧急泄露中止/恢复探测/休眠回拨/失败对账", () => TestQaCoordinatorTimingAndFaults(assert).GetAwaiter().GetResult());
        runGroup("12. QA-2 防火墙卡死非阻塞心跳/探针/紧急熔断/防重开/超时恢复", () => TestQa2HungFirewallNonBlocking(assert).GetAwaiter().GetResult());
        runGroup("13. 崩溃恢复/遗留封禁对账/持久化轮转脱敏/3.0 UI 只读兼容", () => TestCrashRecoveryAndPersistence(assert).GetAwaiter().GetResult());
        runGroup("14. 生产多门禁/配置硬化/ACL 父目录校验/运行期 2.x 冲突隔离", () => TestProductionSafetyGatesAndRuntimeExclusion(assert).GetAwaiter().GetResult());
        runGroup("15. QA-3 & QA-4 适配器离线 DTO 解析/ACL 写位掩码/独立 UDP 防火墙同步", () => TestQa3AndQa4AdaptersAndUdpSync(assert));
    }

    private static string TempDir(string prefix)
    {
        var d = Path.Combine(Path.GetTempPath(), $"ipg3-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static void Cleanup(string d)
    {
        try { if (Directory.Exists(d)) Directory.Delete(d, true); } catch { }
    }

    // =========================================================================
    // GROUP 8: QA-1 Hosts Regression (exact ReviewCases + concurrency + domain allowlist)
    // =========================================================================
    private static void TestQa1HostsEngine(Action<bool, string> assert)
    {
        var root = TempDir("hosts");
        try
        {
            var file = Path.Combine(root, "isolated-hosts.txt");
            var bak = Path.Combine(root, "backup.data");

            var fixtures = new[]
            {
                "",
                "# test\r\n",
                "# 不改\r\n127.0.0.1 a.test",
                "\ufeff# text\n",
                "#mix\r\n\n"
            };

            for (int i = 0; i < fixtures.Length; i++)
            {
                var orig = Encoding.UTF8.GetBytes(fixtures[i]);
                File.WriteAllBytes(file, orig);
                var r1 = HostsManagedFileEngine.ApplyToFile(file, bak, block: true);
                var r2 = HostsManagedFileEngine.ApplyToFile(file, bak, block: true);
                var r3 = HostsManagedFileEngine.ApplyToFile(file, bak, block: false);
                var after = File.ReadAllBytes(file);
                assert(r1.Success && r1.Changed && r2.Success && !r2.Changed && r3.Success && orig.SequenceEqual(after),
                    $"QA-1 roundtrip-{i} 封禁/幂等/解封 100% 原字节还原");
            }

            var preserveCases = new[]
            {
                ("foreign-line", HostsManagedFileEngine.BuildManagedSection().Replace(HostsManagedFileEngine.EndMarker, "198.51.100.4 other.test\r\n" + HostsManagedFileEngine.EndMarker)),
                ("double", HostsManagedFileEngine.BuildManagedSection() + "\n" + HostsManagedFileEngine.BuildManagedSection()),
                ("v2", HostsManagedFileEngine.LegacyV2BeginMarker + "\r\n" + HostsManagedFileEngine.LegacyV2EndMarker),
                ("truncated", HostsManagedFileEngine.BeginMarker)
            };

            foreach (var (name, content) in preserveCases)
            {
                var orig = Encoding.UTF8.GetBytes(content);
                File.WriteAllBytes(file, orig);
                var rUnblock = HostsManagedFileEngine.ApplyToFile(file, bak, block: false);
                var rBlock = HostsManagedFileEngine.ApplyToFile(file, bak, block: true);
                assert(!rUnblock.Success && !rBlock.Success && orig.SequenceEqual(File.ReadAllBytes(file)),
                    $"QA-1 preserve-{name} 写与解双路径均拒绝且原字节完好无损");
            }

            // Concurrent edit detection before commit
            var baseBytes = Encoding.UTF8.GetBytes("127.0.0.1 localhost\r\n");
            File.WriteAllBytes(file, baseBytes);
            var conc = HostsManagedFileEngine.ApplyToFile(file, bak, block: true, beforeCommitHookForTesting: p =>
            {
                File.AppendAllText(p, "# concurrent user edit\r\n", Encoding.UTF8);
            });
            assert(!conc.Success && conc.ErrorCode == "CONCURRENT_MODIFICATION" &&
                   File.ReadAllText(file, Encoding.UTF8).Contains("concurrent user edit", StringComparison.Ordinal),
                "并发修改 hosts 时拒绝覆盖并保留外部修改");

            // Non-Claude domain (e.g. OpenAI / GPT / proxy) MUST be rejected!
            bool rejectedNonClaude = false;
            try { HostsManagedFileEngine.ValidateAndNormalizeDomains(new[] { "chatgpt.com" }); }
            catch { rejectedNonClaude = true; }
            assert(rejectedNonClaude, "hosts 引擎严格拒绝非 Claude 域名 (如 chatgpt.com)");
        }
        finally { Cleanup(root); }
    }

    // =========================================================================
    // GROUP 9: QA-1 Firewall Sync Regression (exact ReviewCases + opt-in + audit)
    // =========================================================================
    private static void TestQa1FirewallSync(Action<bool, string> assert)
    {
        var root = TempDir("fw");
        try
        {
            const string key = "00112233445566778899ABCD";
            const string version = "19.12345.1.0";
            const string sid = "S-1-5-21-111-111-111-1001";
            var testRoot = Path.Combine(root, "apps");
            var pkgName = $"Claude_{version}_x64__pzs8sxrjxfjjc";
            var pkg = new InstalledAppxCandidate("Claude", "Claude_pzs8sxrjxfjjc", pkgName, version, "pzs8sxrjxfjjc",
                "Ok", "Store", false, Path.Combine(testRoot, pkgName), sid, true, false);

            static FirewallRuleRecord MakeRule(FirewallRuleSpec s) => new(
                s.Name, s.Name, s.Group, s.DisplayName, s.Description, s.Program,
                "Outbound", "Block", "Any", "Any", true, "Any", "Any", "Any", s.RemoteAddresses,
                "Any", "Any", "Any", "NotRequired", "NotRequired", "Any", "Any", "Any", "Block", "", "OK", true, false);

            foreach (var kind in new[] { "good", "lost-v4", "changed-on-rollback", "existing-foreign", "duplicate" })
            {
                var old = MakeRule(FirewallSyncEngine.BuildV3RuleSpec(key, "19.11111.1.0_x64", "4", testRoot));
                var rules = new List<FirewallRuleRecord> { old };
                bool wrongDelete = false;
                var currentV4 = MakeRule(FirewallSyncEngine.BuildV3RuleSpec(key, version + "_x64", "4", testRoot));

                if (kind == "existing-foreign")
                    rules.Add(currentV4 with { Group = "third-party", Description = "other" });

                IReadOnlyList<FirewallRuleRecord> Active() =>
                    rules.Where(r => !(kind == "lost-v4" && rules.Count >= 3 && r == currentV4))
                         .Select(r => r with { IsActiveStore = true }).ToArray();

                void Add(FirewallRuleSpec s)
                {
                    if (s.Family == "6" && kind == "changed-on-rollback")
                    {
                        rules[1] = rules[1] with { Group = "third-party" };
                        throw new IOException("synthetic");
                    }
                    rules.Add(MakeRule(s));
                }

                void Remove(string n)
                {
                    if (rules.Any(r => r.Name == n && r.Group == "third-party"))
                        wrongDelete = true;
                    rules.RemoveAll(r => r.Name == n);
                }

                var result = FirewallSyncEngine.SynchronizeRules(
                    key, true, true, true,
                    kind == "duplicate" ? new[] { pkg, pkg } : new[] { pkg },
                    sid, Active, () => rules.ToArray(), Add, Remove, testRoot);

                bool ok = kind == "good"
                    ? (result.Success && result.AddedCount == 2 && result.CleanedSupersededCount == 1)
                    : (!wrongDelete && rules.Contains(old) && !result.Success);

                assert(ok, $"QA-1 fw-{kind} 同步/回滚/冲突保护精确通过");
            }

            // Idempotency + system-route opt-in rejection + reparse point rejection
            var store = new List<FirewallRuleRecord>();
            var r1 = FirewallSyncEngine.SynchronizeRules(key, true, true, true, new[] { pkg }, sid,
                () => store.Select(x => x with { IsActiveStore = true }).ToArray(), () => store.ToArray(),
                s => store.Add(MakeRule(s)), n => store.RemoveAll(x => x.Name == n), testRoot);
            var r2 = FirewallSyncEngine.SynchronizeRules(key, true, true, true, new[] { pkg }, sid,
                () => store.Select(x => x with { IsActiveStore = true }).ToArray(), () => store.ToArray(),
                s => store.Add(MakeRule(s)), n => store.RemoveAll(x => x.Name == n), testRoot);
            assert(r1.Success && r1.AddedCount == 2 && r2.Success && r2.AddedCount == 0 && store.Count == 2,
                "防火墙同步重复执行完全幂等");

            var nonProxy = FirewallSyncEngine.SynchronizeRules(key, true, isLocalLoopbackProxyMode: false, true, new[] { pkg }, sid,
                () => Array.Empty<FirewallRuleRecord>(), () => Array.Empty<FirewallRuleRecord>(), _ => { }, _ => { }, testRoot);
            assert(!nonProxy.Success, "非本机回环代理模式拒绝自动写防火墙规则");

            var linkPkg = pkg with { HasReparsePoint = true };
            var linkRes = FirewallSyncEngine.SynchronizeRules(key, true, true, true, new[] { linkPkg }, sid,
                () => Array.Empty<FirewallRuleRecord>(), () => Array.Empty<FirewallRuleRecord>(), _ => { }, _ => { }, testRoot);
            assert(!linkRes.Success, "包含符号链接/重解析点的应用包被拒绝");

            // UDP + IPv4 + IPv6 audit verification
            var udpRule = MakeRule(FirewallSyncEngine.BuildV3RuleSpec(key, version + "_x64", "4", testRoot)) with
            {
                Name = "User-Claude-UDP", Protocol = "UDP", RemoteAddresses = new[] { "Any" }, IsActiveStore = true
            };
            var auditFull = FirewallSyncEngine.AuditActiveRules(new[] { pkg }, sid, true, true,
                store.Select(x => x with { IsActiveStore = true }).Append(udpRule).ToArray(), DateTimeOffset.Now, testRoot);
            assert(auditFull.Status == "ok" && auditFull.Ipv4 && auditFull.Ipv6 && auditFull.Udp, "防火墙审计核实 IPv4 + IPv6 + UDP 全覆盖");
        }
        finally { Cleanup(root); }
    }

    // =========================================================================
    // GROUP 10: RFC 8489 STUN Protocol & Clash Reject Matcher
    // =========================================================================
    private static void TestStunProtocol(Action<bool, string> assert)
    {
        var req = StunProtocol.BuildBindingRequest();
        var tx = req.AsSpan(8, 12).ToArray();

        var v4Resp = StunProtocol.BuildSyntheticBindingResponse(tx, IPAddress.Parse("1.1.1.1"), 54321, useXorMapped: true);
        var p4 = StunProtocol.ParseBindingResponse(v4Resp, tx);
        assert(p4.Ok && p4.MappedIp == "1.1.1.1" && p4.MappedPort == 54321, "RFC 8489 IPv4 XOR-MAPPED-ADDRESS 解析正确");

        var v6Resp = StunProtocol.BuildSyntheticBindingResponse(tx, IPAddress.Parse("2001:db8::42"), 40001, useXorMapped: true);
        var p6 = StunProtocol.ParseBindingResponse(v6Resp, tx);
        assert(p6.Ok && p6.MappedIp == "2001:db8::42" && p6.MappedPort == 40001, "RFC 8489 IPv6 XOR-MAPPED-ADDRESS (Cookie+TxID) 解析正确");

        var plainResp = StunProtocol.BuildSyntheticBindingResponse(tx, IPAddress.Parse("8.8.8.8"), 12345, useXorMapped: false);
        var pp = StunProtocol.ParseBindingResponse(plainResp, tx);
        assert(pp.Ok && pp.MappedIp == "8.8.8.8" && pp.MappedPort == 12345, "RFC 8489 MAPPED-ADDRESS 解析正确");

        var badTx = new byte[12];
        badTx[0] = (byte)(tx[0] ^ 0xFF);
        assert(!StunProtocol.ParseBindingResponse(v4Resp, badTx).Ok, "STUN 事务 ID 不匹配时拒绝响应");

        var clashLog = "[UDP] 127.0.0.1:51234(IPGuard.ServiceHost.exe) --> stun.l.google.com:19302 match AND(((Network,udp) && (DstPort,19302))) using REJECT";
        assert(StunProtocol.MatchesClashReject(clashLog, 51234, "142.250.1.1"), "Clash UDP 19302 精确源端口 REJECT 日志匹配成功");
        assert(!StunProtocol.MatchesClashReject(clashLog, 51235, "142.250.1.1"), "Clash 源端口不一致时拒绝误判已阻断");
    }

    // =========================================================================
    // GROUP 11: QA.md Real Coordinator Timing, Urgent Leak Abort, Recovery & Faults
    // =========================================================================
    private static async Task TestQaCoordinatorTimingAndFaults(Action<bool, string> assert)
    {
        var root = TempDir("coord");
        try
        {
            var stateDir = Path.Combine(root, "state");
            var hostsFile = Path.Combine(root, "hosts.txt");
            var hostsBak = Path.Combine(root, "hosts.bak");
            File.WriteAllText(hostsFile, "127.0.0.1 localhost\r\n");

            var clock = new FakeClock(new DateTimeOffset(2026, 12, 22, 10, 0, 0, TimeSpan.FromHours(8)));
            const string sid = "S-1-5-21-100-200-300-1001";
            var cfg = new GuardServiceConfig
            {
                StateDirectory = stateDir,
                ProtectedInstallDirectory = Path.Combine(root, "install"),
                TargetUserSid = sid,
                RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy,
                ExplicitProxyUri = "http://127.0.0.1:18080",
                AutoFirewallSyncEnabled = false
            };

            var http = new ConfigurableFakeHttp();
            var geo = new SimpleFakeGeo();
            var dns = new ConfigurableFakeDns(clock);
            var stun = new ConfigurableFakeStun(clock);
            var hosts = new SandboxFileHostsPort(hostsFile, hostsBak);
            var proc = new FakeProcessPort();
            var fw = new SimpleFakeFirewallPort(sid);
            var net = new MutableFakeNetFp("net-A");
            var manual = new FakeManualChannel();

            var engine = new GuardRuleEngine(cfg.Policy);
            var store = new GuardStateStore(stateDir);
            var probes = new ProbeOrchestrator(cfg, clock, new FixedProxyResolver(), http, geo, dns, stun);
            var enf = new EnforcementManager(cfg, hosts, proc, store, engine);
            var coord = new GuardCoordinator(cfg, clock, engine, store, probes, enf, fw, net, manual);

            await coord.InitializeAsync(CancellationToken.None);

            // Helper: advance simulated clock continuously in 2-second ticks (preserving real >15s sleep detection!)
            async Task AdvanceContinuouslyAsync(int totalSec, Func<bool>? stopWhen = null)
            {
                int steps = Math.Max(1, (int)Math.Ceiling(totalSec / 2.0));
                for (int s = 0; s < steps; s++)
                {
                    clock.Advance(2);
                    await coord.TickAsync(CancellationToken.None);
                    var limit = DateTime.UtcNow.AddMilliseconds(400);
                    while (coord.HasInFlightProbe && DateTime.UtcNow < limit)
                    {
                        await Task.Delay(10);
                        await coord.TickAsync(CancellationToken.None);
                    }
                    if (stopWhen is not null && stopWhen()) return;
                }
            }

            // 1. Normal pass -> next probe scheduled in 60s
            await AdvanceContinuouslyAsync(2, () => coord.State.Verdict == "pass");
            assert(coord.State.Verdict == "pass" && !coord.State.Blocked &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 60) < 3,
                "QA.md 正常通过后下次常规巡检间隔为 60s");

            // 2. First Claude miss (2 in-round attempts) -> failStreak=1, NOT blocked, next probe in 12s!
            http.Mode = "claude-miss";
            await AdvanceContinuouslyAsync(62, () => coord.State.FailStreak == 1);
            assert(!coord.State.Blocked && coord.State.FailStreak == 1 &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 12) < 3,
                "QA.md 首次 Claude 缺测（含轮内 2 次尝试）仅计 1 轮并安排 12s 后独立复检");

            // 3. Second consecutive Claude miss 12s later -> triggers availability block (45s/2 rounds), next recheck 4s!
            await AdvanceContinuouslyAsync(14, () => coord.State.Blocked);
            assert(coord.State.Blocked && coord.State.RecoveryGoal == 2 && hosts.Inspect().ManagedSectionValid &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 4) < 3,
                "QA.md 第 2 轮缺测触发可用性熔断，刚熔断后复查间隔为 4s");

            // 4. Continued outage during availability block -> recheck capped at 20s
            await AdvanceContinuouslyAsync(6, () => (coord.NextProbeAt - clock.Now).TotalSeconds >= 18);
            assert(coord.State.Blocked && Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 20) < 3,
                "QA.md 持续不可用期间复查间隔上限为 20s");

            // 5. Confirmed IP_MISMATCH during availability block -> upgrades immediately to strict 120s/3-round policy!
            http.Mode = "mismatch";
            await AdvanceContinuouslyAsync(22, () => coord.State.RecoveryGoal == 3);
            assert(coord.State.Blocked && coord.State.RecoveryGoal == 3 && !engine.IsAvailabilityBlock(coord.State),
                "QA.md 可用性熔断期间确认真实泄露立即升级为严格 120s/3 轮策略");

            // 6. Hosts-blocked safe recovery probe (claude.ai fails locally, attempt #2 succeeds via platform.claude.com DoH-verified recovery!)
            // First pass -> okStreak=1, recheck 4s; 3rd pass while < 120s -> still held until 120s elapses!
            http.Mode = "blocked-recovery";
            await AdvanceContinuouslyAsync(64, () => coord.State.OkStreak == 1);
            assert(coord.State.Blocked && coord.State.OkStreak == 1 && Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 4) < 3,
                "QA.md 熔断期通过安全恢复通道完成第 1 轮通过，复检间隔 4s 且未提前解封");

            await AdvanceContinuouslyAsync(12, () => coord.State.OkStreak >= 3);
            assert(coord.State.Blocked && coord.State.OkStreak >= 3 && (coord.NextProbeAt - clock.Now).TotalSeconds >= 15,
                "QA.md 连续达标 3 轮但未满 120s 最低封锁时长时继续保持锁定");

            // 7. Inject hosts unblock failure -> stays blocked with enforcement=error & pendingClear=true; within 15s reconcile resets okStreak=0!
            hosts.FailNextUnblock = true;
            await AdvanceContinuouslyAsync(130, () => coord.State.Enforcement == "error");
            assert(coord.State.Blocked && coord.State.Enforcement == "error" && coord.State.PendingClear && coord.State.OkStreak == 0,
                "QA.md 解除失败保持熔断状态并清零 okStreak");

            hosts.FailNextUnblock = false;
            await AdvanceContinuouslyAsync(18, () => !coord.State.PendingClear && coord.State.Enforcement == "blocked");
            assert(coord.State.Blocked && !coord.State.PendingClear && coord.State.OkStreak == 0 && coord.State.Enforcement == "blocked",
                "QA.md 15s 对账清除失败的 pendingClear 且不用旧通过记录继续解除");

            // 8. Complete 3 fresh passes -> unblocks cleanly and schedules 3s forced recheck!
            http.Mode = "pass";
            await AdvanceContinuouslyAsync(80, () => !coord.State.Blocked);
            assert(!coord.State.Blocked && !hosts.Inspect().ManagedSectionPresent &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 3) < 3,
                "QA.md 重新连续 3 轮完整通过后自动解除，并安排 3s 后强制复查");

            // 9. Whole-round timeout with NO evidence -> unknown (PROBE_TIMEOUT), NEVER TUNNEL_DOWN!
            http.HangAll = true;
            // Advance 4s in 2s steps to launch hung probe, then advance 2s steps past roundTimeoutSec (45s) without tripping sleep!
            for (int s = 0; s < 26; s++)
            {
                clock.Advance(2);
                await coord.TickAsync(CancellationToken.None);
                if (coord.State.Warnings.Any(w => w.StartsWith("PROBE_TIMEOUT", StringComparison.Ordinal)))
                    break;
            }
            http.HangAll = false;
            assert(!coord.State.Blocked && coord.State.Verdict == "unknown" &&
                   coord.State.Warnings.Any(w => w.StartsWith("PROBE_TIMEOUT", StringComparison.Ordinal)) &&
                   !coord.State.LastProblems.Any(p => p.StartsWith("TUNNEL_DOWN", StringComparison.Ordinal)),
                "QA.md 无证据整轮超时记为 unknown (PROBE_TIMEOUT)，绝不当作 4 路全失败");

            // 10. Urgent leak (IP_MISMATCH) aborts immediately even while another probe (openai) is hung!
            http.Mode = "urgent-leak-with-hung-openai";
            for (int s = 0; s < 35 && !coord.State.Blocked; s++)
            {
                clock.Advance(2);
                await coord.TickAsync(CancellationToken.None);
                if (coord.HasInFlightProbe)
                {
                    await Task.Delay(30);
                    await coord.TickAsync(CancellationToken.None);
                }
            }
            assert(coord.State.Blocked && coord.State.Reasons.Any(r => r.StartsWith("IP_MISMATCH", StringComparison.Ordinal)),
                "QA.md 泄露一旦确认立即熔断，不等待其他卡住的探针请求");

            // 11. Manual control: unauthorized non-admin rejected; authorized admin unblock cancels in-flight & unlocks
            manual.Enqueue(new ManualControlCommand(ManualCommandKind.Unblock, sid, CallerIsAdministrator: false, clock.Now));
            await coord.TickAsync(CancellationToken.None);
            assert(coord.State.Blocked, "QA.md 非管理员手动解除请求被严格拒绝");

            manual.Enqueue(new ManualControlCommand(ManualCommandKind.Unblock, sid, CallerIsAdministrator: true, clock.Now));
            await coord.TickAsync(CancellationToken.None);
            assert(!coord.State.Blocked, "QA.md 本人管理员手动解除立即生效");

            // 12. Sleep > 15s & clock rollback cancel in-flight probe, clear DNS/STUN & streaks, schedule 2s recheck!
            http.HangAll = true;
            clock.Advance(2);
            await coord.TickAsync(CancellationToken.None);
            clock.Advance(2);
            await coord.TickAsync(CancellationToken.None); // launches hung probe at +3s
            assert(coord.HasInFlightProbe, "测试前置：挂起探针已在途");
            clock.Advance(20); // intentional > 15s sleep gap!
            await coord.TickAsync(CancellationToken.None);
            assert(!coord.HasInFlightProbe && coord.State.Dns is null && coord.State.WebRtc is null &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 2) < 1,
                "QA.md 休眠 >15s 取消在途探针、清缓存与计数并安排 2s 后强制复检");

            // Backward clock rewind
            clock.Advance(-30);
            await coord.TickAsync(CancellationToken.None);
            assert(coord.State.Warnings.Any(w => w.StartsWith("NETWORK_CHANGED", StringComparison.Ordinal)) &&
                   Math.Abs((coord.NextProbeAt - clock.Now).TotalSeconds - 2) < 1,
                "QA.md 时钟回拨触发取消、清缓存并安排 2s 后强制复检");
        }
        finally { Cleanup(root); }
    }

    // =========================================================================
    // GROUP 12: QA-2 Hung Firewall API Must NOT Block Heartbeat, Probes, Leak Block, or Anti-Reopen
    // =========================================================================
    private static async Task TestQa2HungFirewallNonBlocking(Action<bool, string> assert)
    {
        var root = TempDir("hungfw");
        try
        {
            var stateDir = Path.Combine(root, "state");
            var hostsFile = Path.Combine(root, "hosts.txt");
            var hostsBak = Path.Combine(root, "hosts.bak");
            File.WriteAllText(hostsFile, "127.0.0.1 localhost\r\n");

            var start = DateTimeOffset.UnixEpoch.AddYears(54);
            var clock = new FakeClock(start);
            const string sid = "S-1-5-21-111-222-333-1001";
            var cfg = new GuardServiceConfig
            {
                StateDirectory = stateDir,
                ProtectedInstallDirectory = Path.Combine(root, "install"),
                TargetUserSid = sid,
                RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy,
                ExplicitProxyUri = "http://127.0.0.1:18080",
                AutoFirewallSyncEnabled = true
            };

            var hungFw = new HangingFakeFirewallPort(sid);
            var http = new ConfigurableFakeHttp { Mode = "mismatch" }; // urgent leak while firewall hangs!
            var geo = new SimpleFakeGeo();
            var dns = new ConfigurableFakeDns(clock);
            var stun = new ConfigurableFakeStun(clock);
            var hosts = new SandboxFileHostsPort(hostsFile, hostsBak);
            var proc = new FakeProcessPort();
            var net = new MutableFakeNetFp("lab1");

            var engine = new GuardRuleEngine(cfg.Policy);
            var store = new GuardStateStore(stateDir);
            var probes = new ProbeOrchestrator(cfg, clock, new FixedProxyResolver(), http, geo, dns, stun);
            var enf = new EnforcementManager(cfg, hosts, proc, store, engine);
            var coord = new GuardCoordinator(cfg, clock, engine, store, probes, enf, hungFw, net);

            await coord.InitializeAsync(CancellationToken.None);

            // Exact QA-2 ReviewHeartbeat scenario: 4 ticks x 2s = 8s while ListClaudePackagesAsync NEVER returns!
            var loopTask = Task.Run(async () =>
            {
                for (int i = 0; i < 4; i++)
                {
                    clock.Advance(2);
                    await coord.TickAsync(CancellationToken.None);
                    await Task.Delay(35);
                }
            });

            bool ticksCompletedFast = await Task.WhenAny(loopTask, Task.Delay(1500)) == loopTask;
            if (ticksCompletedFast) await loopTask;

            var beatTs = JsonDocument.Parse(File.ReadAllText(store.HeartbeatFilePath)).RootElement.GetProperty("ts").GetDateTimeOffset();
            var elapsed = (beatTs - start).TotalSeconds;
            assert(ticksCompletedFast && hungFw.CallStarted && elapsed >= 8.0,
                $"QA-2 防火墙卡死期间 4 轮 Tick 立即返回且心跳推进 {elapsed:F0}s（无卡死）");
            assert(coord.State.Blocked && hosts.Inspect().ManagedSectionValid,
                "QA-2 防火墙卡死期间出口检查与紧急泄露熔断仍立即完成");
            assert(proc.KillCalls >= 2,
                $"QA-2 防火墙卡死期间封锁态持续防重开正常执行 (killCalls={proc.KillCalls})");

            // Advance past 25s firewall job timeout in continuous 2s ticks (without tripping >15s sleep!)
            for (int s = 0; s < 14; s++)
            {
                clock.Advance(2);
                await coord.TickAsync(CancellationToken.None);
            }
            assert(!coord.HasInFlightFirewallJob && coord.LatestFirewall?.Status == "unknown",
                "QA-2 防火墙挂起超 25s 后自动超时取消并标记为 unknown（绝不伪称通过）");

            // Now release the old hung task and verify it CANNOT write rules!
            hungFw.ReleaseHungCall(allowFutureSuccess: true);
            await Task.Delay(60);
            assert(hungFw.WriteCalls == 0, "QA-2 已超时取消的旧防火墙任务释放后绝不能继续写入规则");

            // Next scheduled audit after recovery succeeds cleanly (step continuously until audit interval elapses)
            for (int s = 0; s < 160; s++)
            {
                clock.Advance(2);
                await coord.TickAsync(CancellationToken.None);
                if (hungFw.WriteCalls == 2 && !coord.HasInFlightFirewallJob) break;
                if (coord.HasInFlightFirewallJob) await Task.Delay(15);
            }
            assert(coord.LatestFirewall is not null && hungFw.WriteCalls == 2,
                "QA-2 防火墙接口恢复后后续审计与补规则自动恢复正常");
        }
        finally { Cleanup(root); }
    }

    // =========================================================================
    // GROUP 13: Crash Recovery, Orphan Hosts, Rotation & Preview V3 Read Compatibility
    // =========================================================================
    private static async Task TestCrashRecoveryAndPersistence(Action<bool, string> assert)
    {
        var root = TempDir("crash");
        try
        {
            var stateDir = Path.Combine(root, "state");
            var hostsFile = Path.Combine(root, "hosts.txt");
            var hostsBak = Path.Combine(root, "hosts.bak");
            Directory.CreateDirectory(stateDir);

            // Simulate crash with corrupt state.json AND orphan 3.0 hosts block left behind!
            File.WriteAllText(Path.Combine(stateDir, "state.json"), "{\"blocked\":");
            File.WriteAllText(Path.Combine(stateDir, "rounds.jsonl"), "{\"v\":1,\"ts\":\"partial"); // partial tail without newline
            HostsManagedFileEngine.ApplyToFile(hostsFile, hostsBak, block: true);

            var clock = new FakeClock(new DateTimeOffset(2026, 12, 22, 11, 0, 0, TimeSpan.FromHours(8)));
            const string sid = "S-1-5-21-100-200-300-1001";
            var cfg = new GuardServiceConfig
            {
                StateDirectory = stateDir,
                ProtectedInstallDirectory = Path.Combine(root, "install"),
                TargetUserSid = sid,
                RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy,
                ExplicitProxyUri = "http://127.0.0.1:18080"
            };
            var store = new GuardStateStore(stateDir);
            var engine = new GuardRuleEngine(cfg.Policy);
            var hosts = new SandboxFileHostsPort(hostsFile, hostsBak);
            var proc = new FakeProcessPort();
            var enf = new EnforcementManager(cfg, hosts, proc, store, engine);
            var probes = new ProbeOrchestrator(cfg, clock, new FixedProxyResolver(), new ConfigurableFakeHttp(), new SimpleFakeGeo(), new ConfigurableFakeDns(clock), new ConfigurableFakeStun(clock));
            var coord = new GuardCoordinator(cfg, clock, engine, store, probes, enf, new SimpleFakeFirewallPort(sid), new MutableFakeNetFp("n1"));

            await coord.InitializeAsync(CancellationToken.None);
            assert(coord.State.Blocked && coord.State.Reasons.Contains("ORPHAN_HOSTS"),
                "崩溃重启时检测到遗留 3.0 hosts 封禁自动对账进入保护状态 (ORPHAN_HOSTS)");

            // Verify rounds.jsonl appends safely after partial tail and never leaks IPs/URLs
            store.AppendRound(coord.State, GuardDecision.Hold, clock.Now);
            var lines = File.ReadAllLines(store.RoundsFilePath);
            assert(lines.Length == 2 && lines[0].Contains("partial") && JsonDocument.Parse(lines[1]).RootElement.GetProperty("v").GetInt32() == 1,
                "rounds.jsonl 在崩溃坏尾后安全补换行续写不破坏格式");

            // Verify Preview Core GuardStateLoader reads 3.0 candidate state cleanly and labels it as 3.0 candidate!
            var snap = GuardStateLoader.LoadReal(stateDir, DataSourceMode.RealManual, "3.0 沙盒", nowOverride: clock.Now);
            var report = RedactedDiagnosticsBuilder.BuildReport(snap, detailed: true);
            assert(snap.IsV3CandidateBackend && snap.SourceDisplayLabel.Contains("3.0 离线记录", StringComparison.Ordinal) &&
                   !RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(report),
                "Preview UI 核心正确识别 3.0 候选后台状态目录并准确标识来源，脱敏报告零泄露");
        }
        finally { Cleanup(root); }
    }

    // =========================================================================
    // GROUP 14: Production Safety Gates, Config Hardening & Runtime Legacy 2.x Conflict Isolation
    // =========================================================================
    private static async Task TestProductionSafetyGatesAndRuntimeExclusion(Action<bool, string> assert)
    {
        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var validInstall = Path.Combine(progFiles, "IP-Guard-3.0");
        var validState = Path.Combine(progData, "IP-Guard-3.0", "state");
        var validCfgPath = Path.Combine(validInstall, "config.json");

        var validCfg = new GuardServiceConfig
        {
            DeploymentMode = "production-service",
            AllowLiveEnforcement = true,
            StateDirectory = validState,
            ProtectedInstallDirectory = validInstall,
            TargetUserSid = "S-1-5-21-1000-2000-3000-1001",
            RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy,
            ExplicitProxyUri = "http://127.0.0.1:18080"
        };

        var goodSec = new HostSecuritySnapshot(true, true, true, false, true, false, true, false, validInstall, validCfgPath, true, true, true, true);
        var clearLegacy = new LegacyConflictReport(LegacyConflictStatus.Clear, Array.Empty<string>());

        var passGate = ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath,
            new StubSec(goodSec), new StubLegacy(clearLegacy));
        assert(passGate.Allowed, "全部安全门禁与 2.x 互斥均满足时允许生产启动");

        // Deny when default launch (missing --run-service)
        assert(!ProductionSafetyGate.Evaluate(false, validCfg, validInstall, validCfgPath, new StubSec(goodSec), new StubLegacy(clearLegacy)).Allowed,
            "缺少 --run-service 时拒绝生产启动");

        // Deny non-SCM / non-admin / user-writable ACL / parent dir ACL / state content ACL / reparse point
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec with { IsInvokedByScm = false }), new StubLegacy(clearLegacy)).Allowed,
            "非 SCM 交互调用拒绝生产启动");
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec with { ConfigFileAdminProtectedAcl = false }), new StubLegacy(clearLegacy)).Allowed,
            "普通用户可写配置文件拒绝生产启动");
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec with { ParentDirsAdminProtectedAcl = false }), new StubLegacy(clearLegacy)).Allowed,
            "父目录链 ACL 不受保护时拒绝生产启动");
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec with { StateContentsAdminProtectedAcl = false }), new StubLegacy(clearLegacy)).Allowed,
            "受保护 state 目录内容 ACL 异常时拒绝生产启动");

        // Deny legacy 2.x conflict AND deny UNKNOWN legacy status (fail-closed!)
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec),
            new StubLegacy(new LegacyConflictReport(LegacyConflictStatus.ConflictDetected, new[] { "2.x task" }))).Allowed,
            "检测到旧版 2.x 冲突时严格拒绝启动");
        assert(!ProductionSafetyGate.Evaluate(true, validCfg, validInstall, validCfgPath, new StubSec(goodSec),
            new StubLegacy(new LegacyConflictReport(LegacyConflictStatus.Unknown, new[] { "unreadable" }))).Allowed,
            "旧版 2.x 冲突状态未知时按故障关闭原则拒绝启动");

        // Config hardening: invalid enum, missing proxy, untrusted probe URL, arbitrary state dir
        var badEnum = new GuardServiceConfig { DeploymentMode = "production-service", AllowLiveEnforcement = true, StateDirectory = validState, TargetUserSid = validCfg.TargetUserSid, RoutePolicy = (NetworkRoutePolicy)99 };
        assert(!GuardServiceConfig.Validate(badEnum, true).Valid, "拒绝无效 routePolicy 枚举值");

        var missingProxy = new GuardServiceConfig { DeploymentMode = "production-service", AllowLiveEnforcement = true, StateDirectory = validState, TargetUserSid = validCfg.TargetUserSid, RoutePolicy = NetworkRoutePolicy.ExplicitLoopbackProxy, ExplicitProxyUri = "" };
        assert(!GuardServiceConfig.Validate(missingProxy, true).Valid, "ExplicitLoopbackProxy 缺少代理地址时拒绝");

        var rogueProbe = new GuardServiceConfig
        {
            DeploymentMode = "production-service", AllowLiveEnforcement = true, StateDirectory = validState,
            TargetUserSid = validCfg.TargetUserSid, RoutePolicy = NetworkRoutePolicy.SystemRoute,
            Probes = new[] { new ProbeEndpointConfig { Name = "claude", Url = "https://evil.example.invalid/trace" } }
        };
        assert(!GuardServiceConfig.Validate(rogueProbe, true).Valid, "生产模式拒绝将探针重定向到非白名单主机");

        var userStateDir = new GuardServiceConfig { DeploymentMode = "production-service", AllowLiveEnforcement = true, StateDirectory = @"C:\Users\Public\state", TargetUserSid = validCfg.TargetUserSid, RoutePolicy = NetworkRoutePolicy.SystemRoute };
        assert(!GuardServiceConfig.Validate(userStateDir, true).Valid, "生产模式拒绝将 stateDirectory 指向 ProgramData\\IP-Guard-3.0 之外路径");

        // Runtime legacy 2.x restart isolation inside GuardCoordinator
        var tmp = TempDir("rtlegacy");
        try
        {
            var clock = new FakeClock(DateTimeOffset.Now);
            var rtCfg = new GuardServiceConfig { StateDirectory = tmp, ProtectedInstallDirectory = Path.Combine(tmp, "inst"), TargetUserSid = validCfg.TargetUserSid };
            var legacyStub = new MutableLegacyDetector(LegacyConflictStatus.Clear);
            var store = new GuardStateStore(tmp);
            var engine = new GuardRuleEngine(rtCfg.Policy);
            var coord = new GuardCoordinator(
                rtCfg, clock, engine, store,
                new ProbeOrchestrator(rtCfg, clock, new FixedProxyResolver(), new ConfigurableFakeHttp(), new SimpleFakeGeo(), new ConfigurableFakeDns(clock), new ConfigurableFakeStun(clock)),
                new EnforcementManager(rtCfg, new SandboxFileHostsPort(Path.Combine(tmp, "h.txt"), Path.Combine(tmp, "h.bak")), new FakeProcessPort(), store, engine),
                new SimpleFakeFirewallPort(rtCfg.TargetUserSid),
                new MutableFakeNetFp("n1"),
                runtimeLegacyDetector: legacyStub);

            await coord.InitializeAsync(CancellationToken.None);
            legacyStub.Status = LegacyConflictStatus.ConflictDetected;
            clock.Advance(16); // triggers 15s watchdog reconcile -> launches non-blocking legacy check
            await coord.TickAsync(CancellationToken.None);
            for (int w = 0; w < 20 && !coord.IsLegacyConflictHalted; w++)
            {
                await Task.Delay(15);
                await coord.TickAsync(CancellationToken.None);
            }
            assert(coord.IsLegacyConflictHalted && coord.State.EnforcementError == "LEGACY_V2_CONFLICT_RUNTIME",
                "主循环运行期检测到旧版 2.x 重启时立即非阻塞隔离停机并告警");
        }
        finally { Cleanup(tmp); }
    }

    // =========================================================================
    // GROUP 15: QA-3 & QA-4 Adapter Offline DTO Parsing, Pure NTFS Write Bitmask & Opt-In UDP Sync
    // =========================================================================
    private static void TestQa3AndQa4AdaptersAndUdpSync(Action<bool, string> assert)
    {
        // 1. Appx JSON single-object + BOM + real fields (including bad Status / DevMode / wrong publisher)
        const string sid = "S-1-5-21-1000-2000-3000-1001";
        var singleAppxJson = "\uFEFF" + """
{"Name":"Claude","PackageFamilyName":"Claude_pzs8sxrjxfjjc","PackageFullName":"Claude_1.2.482.0_x64__pzs8sxrjxfjjc","Version":"1.2.482.0","PublisherId":"pzs8sxrjxfjjc","Status":"Ok","SignatureKind":"Store","IsDevelopmentMode":false,"InstallLocation":"C:\\Program Files\\WindowsApps\\Claude_1.2.482.0_x64__pzs8sxrjxfjjc","ExecutableExists":true,"HasReparsePoint":false}
""";
        var pkgs = AdapterDataParsers.ParseAppxPackagesJson(singleAppxJson, sid);
        assert(pkgs.Count == 1 && pkgs[0].Status == "Ok" && pkgs[0].SignatureKind == "Store" && !pkgs[0].IsDevelopmentMode,
            "QA-3 Appx 单对象 + BOM JSON 准确解析真实字段");

        bool threwOnCorruptAppx = false;
        try { AdapterDataParsers.ParseAppxPackagesJson("{broken", sid); } catch { threwOnCorruptAppx = true; }
        assert(threwOnCorruptAppx, "QA-3 Appx 查询损坏 JSON 抛出异常而非伪装空数组");

        // 2. Firewall dual-store JSON with IPv6 range normalization (::/128, uppercase FFFF) & real filter fields
        var fwJson = """
{"Name":"IPGuard3-Desktop-00112233445566778899ABCD-1.2.482.0_x64-IPv6","InstanceID":"id1","Group":"IP-Guard 3.0 Claude Desktop 00112233445566778899ABCD","DisplayName":"IP-Guard 3.0 Claude Desktop 1.2.482.0_x64 IPv6","Description":"desc","Program":"C:\\Program Files\\WindowsApps\\Claude_1.2.482.0_x64__pzs8sxrjxfjjc\\app\\Claude.exe","Package":"Any","Direction":"Outbound","Action":"Block","Profile":"Any","Protocol":"Any","Enabled":true,"LocalPort":"Any","RemotePort":"Any","LocalAddress":"Any","RemoteAddress":["::/128","::2-FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"],"LocalUser":"Any","RemoteUser":"Any","RemoteMachine":"Any","Authentication":"NotRequired","Encryption":"NotRequired","Service":"Any","InterfaceAlias":"Any","InterfaceType":"Any","EdgeTraversalPolicy":"Block","Owner":"","PrimaryStatus":"OK","EnforcementStatus":["Enforced"]}
""";
        var activeParsed = AdapterDataParsers.ParseFirewallRulesJson(fwJson, isActiveStore: true);
        assert(activeParsed.Count == 1 && activeParsed[0].IsActiveStore && activeParsed[0].Enforced &&
               activeParsed[0].RemoteAddresses[0] == "::" &&
               activeParsed[0].RemoteAddresses[1] == "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "QA-3 防火墙 ActiveStore 单对象解析与 IPv6 范围规范化 (::/128 -> ::, 小写) 精确通过");

        // Enabled=true but EnforcementStatus=["NotApplicable"] must NOT be treated as Enforced!
        var notEnforcedJson = fwJson.Replace("\"Enforced\"", "\"NotApplicable\"");
        var notEnfParsed = AdapterDataParsers.ParseFirewallRulesJson(notEnforcedJson, isActiveStore: true);
        assert(notEnfParsed.Count == 1 && notEnfParsed[0].Enabled && !notEnfParsed[0].Enforced,
            "QA-3 Enabled=true 但 EnforcementStatus 非 Enforced 时绝不误判为已生效");

        // 3. Pure NTFS write bitmask ACL evaluation (ReadAndExecute for Users MUST pass; WriteData for Users MUST fail; TrustedInstaller & ProgramData sibling-create MUST pass!)
        const string adminSid = AdapterDataParsers.BuiltinAdministratorsSid;
        const string usersSid = AdapterDataParsers.BuiltinUsersSid;
        var readOnlyUsersRules = new[]
        {
            new AdapterDataParsers.AclRuleDto(adminSid, true, 0x001F01FFu, HasInheritance: true),
            new AdapterDataParsers.AclRuleDto(usersSid, true, AdapterDataParsers.RightReadAndExecute, HasInheritance: true)
        };
        assert(AdapterDataParsers.EvaluateStrictAdminAcl(AdapterDataParsers.TrustedInstallerSid, readOnlyUsersRules),
            "QA-3 TrustedInstaller 所有者 + Users 仅 ReadAndExecute（无写位）正确放行，不因 Modify 含读位误拒");

        var writableUsersRules = new[]
        {
            new AdapterDataParsers.AclRuleDto(adminSid, true, 0x001F01FFu, HasInheritance: true),
            new AdapterDataParsers.AclRuleDto(usersSid, true, AdapterDataParsers.RightWriteDataOrAddFile, HasInheritance: false)
        };
        assert(!AdapterDataParsers.EvaluateStrictAdminAcl(adminSid, writableUsersRules, isProgramDataRootParent: false),
            "QA-3 受保护目录授予 Users WriteData 时严格拒绝");
        assert(AdapterDataParsers.EvaluateStrictAdminAcl(adminSid, writableUsersRules, isProgramDataRootParent: true),
            "QA-3 C:\\ProgramData 根目录非继承兄弟创建权限不误判为可篡改已存在子目录");

        // 4. QA-4 Opt-in UDP rule sync vs default 2-rule sync (both tested!)
        const string key = "00112233445566778899ABCD";
        var rules = new List<FirewallRuleRecord>();
        void AddRule(FirewallRuleSpec s)
        {
            var proto = string.Equals(s.Family, "UDP", StringComparison.OrdinalIgnoreCase) ? "UDP" : "Any";
            rules.Add(new FirewallRuleRecord(s.Name, s.Name, s.Group, s.DisplayName, s.Description, s.Program,
                "Outbound", "Block", "Any", proto, true, "Any", "Any", "Any", s.RemoteAddresses,
                "Any", "Any", "Any", "NotRequired", "NotRequired", "Any", "Any", "Any", "Block", "", "OK", true, false));
        }

        // Default (includeUdpRule=false): creates 2 rules -> audit truthfully reports missing UDP!
        var twoRes = FirewallSyncEngine.SynchronizeRules(key, true, true, true, pkgs, sid,
            () => rules.Select(r => r with { IsActiveStore = true }).ToArray(), () => rules.ToArray(),
            AddRule, n => rules.RemoveAll(x => x.Name == n), includeUdpRule: false);
        var auditWithoutUdp = FirewallSyncEngine.AuditActiveRules(pkgs, sid, true, true,
            rules.Select(r => r with { IsActiveStore = true }).ToArray(), DateTimeOffset.Now);
        assert(twoRes.Success && twoRes.AddedCount == 2 && auditWithoutUdp.Status == "missing" && !auditWithoutUdp.Udp,
            "QA-4 默认仅补 IPv4/IPv6 两条规则时如实报告 UDP 缺失（绝不伪造 udp=true）");

        // Opt-in (includeUdpRule=true): adds matching UDP/Any rule -> audit reports full OK (IPv4 + IPv6 + UDP)!
        var threeRes = FirewallSyncEngine.SynchronizeRules(key, true, true, true, pkgs, sid,
            () => rules.Select(r => r with { IsActiveStore = true }).ToArray(), () => rules.ToArray(),
            AddRule, n => rules.RemoveAll(x => x.Name == n), includeUdpRule: true);
        var auditWithUdp = FirewallSyncEngine.AuditActiveRules(pkgs, sid, true, true,
            rules.Select(r => r with { IsActiveStore = true }).ToArray(), DateTimeOffset.Now);
        assert(threeRes.Success && threeRes.AddedCount == 1 && rules.Count == 3 &&
               auditWithUdp.Status == "ok" && auditWithUdp.Ipv4 && auditWithUdp.Ipv6 && auditWithUdp.Udp,
            "QA-4 显式开启独立 UDP 防护选项后补齐受管 UDP 规则，审计通过且三项全绿");
    }

    // =========================================================================
    // OFFLINE PORT FAKES FOR TESTS
    // =========================================================================
    private sealed class FakeClock(DateTimeOffset start) : IClock
    {
        public DateTimeOffset Now { get; private set; } = start;
        public void Advance(double sec) => Now = Now.AddSeconds(sec);
        public Task DelayAsync(TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FixedProxyResolver : IProxyPolicyResolver
    {
        public ResolvedRoute Resolve(GuardServiceConfig config) => new(true, "proxy", config.ExplicitProxyUri, true, null);
    }

    private sealed class ConfigurableFakeHttp : IHttpProbeTransport
    {
        public string Mode { get; set; } = "pass";
        public bool HangAll { get; set; }

        public async Task<HttpProbeResponse> SendAsync(HttpProbeRequest req, CancellationToken ct)
        {
            if (HangAll)
            {
                await Task.Delay(Timeout.Infinite, ct);
            }

            if (Mode == "urgent-leak-with-hung-openai")
            {
                if (req.Url.Contains("chatgpt.com"))
                    await Task.Delay(Timeout.Infinite, ct);
                if (req.Url.Contains("my.ip.cn"))
                    return new HttpProbeResponse(true, "IP: 8.8.8.8", ProbeTransportError.None, 0, 10);
                if (req.Url.Contains("claude.ai"))
                    return new HttpProbeResponse(true, "h=claude.ai\nip=1.1.1.1\nloc=SG", ProbeTransportError.None, 0, 10);
                return new HttpProbeResponse(true, "ip=1.1.1.1\nloc=SG", ProbeTransportError.None, 0, 10);
            }

            if (Mode == "claude-miss" && req.Url.Contains("claude.ai"))
                return new HttpProbeResponse(false, string.Empty, ProbeTransportError.Timeout, 28, 100);

            if (Mode == "blocked-recovery" && req.Url.Contains("claude.ai"))
            {
                // Primary fails due to hosts block; attempt #2 with ClaudePlatformRecovery succeeds!
                if (!req.ClaudePlatformRecovery)
                    return new HttpProbeResponse(false, string.Empty, ProbeTransportError.ConnectFailure, 7, 15);
                return new HttpProbeResponse(true, "h=claude.ai\nip=1.1.1.1\nloc=SG", ProbeTransportError.None, 0, 40);
            }

            if (Mode == "mismatch" && req.Url.Contains("my.ip.cn"))
                return new HttpProbeResponse(true, "IP: 8.8.8.8", ProbeTransportError.None, 0, 20);

            if (req.Url.Contains("claude.ai"))
                return new HttpProbeResponse(true, "h=claude.ai\nip=1.1.1.1\nloc=SG", ProbeTransportError.None, 0, 20);
            if (req.Url.Contains("my.ip.cn"))
                return new HttpProbeResponse(true, "IP: 1.1.1.1", ProbeTransportError.None, 0, 25);
            return new HttpProbeResponse(true, "ip=1.1.1.1\nloc=SG", ProbeTransportError.None, 0, 15);
        }

        public Task<IReadOnlyList<string>> ResolveDohIpv4Async(string host, ResolvedRoute route, int timeoutSec, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<string>>(new[] { "1.1.1.1" });
    }

    private sealed class SimpleFakeGeo : IGeoLookupClient
    {
        public Task<GeoLookupResult> LookupSingleAsync(string ip, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new GeoLookupResult(true, "sg", "fake"));
        public Task<IReadOnlyDictionary<string, GeoLookupResult>> LookupBatchAsync(IReadOnlyList<string> ips, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult<IReadOnlyDictionary<string, GeoLookupResult>>(ips.Distinct().ToDictionary(x => x, _ => new GeoLookupResult(true, "sg", "fake")));
    }

    private sealed class ConfigurableFakeDns(IClock clock) : IDnsLeakProbeClient
    {
        public Task<DnsProbeOutcome> CheckAsync(ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new DnsProbeOutcome(clock.Now, true, "ok", new[] { "1.1.1.1" }, Array.Empty<string>(), 0, "ok"));
    }

    private sealed class ConfigurableFakeStun(IClock clock) : IStunProbeClient
    {
        public Task<StunProbeOutcome> CheckAsync(IReadOnlyList<string> expectedHttpIps, Func<CancellationToken, Task<FirewallAuditOutcome>> audit, DateTimeOffset deadline, CancellationToken ct) =>
            Task.FromResult(new StunProbeOutcome(clock.Now, true, "protected", expectedHttpIps.FirstOrDefault() ?? "1.1.1.1", "maps-to-tunnel-exit", false, false));
    }

    private sealed class SandboxFileHostsPort(string path, string bak) : IHostsFilePort
    {
        public bool FailNextUnblock { get; set; }
        public HostsInspectionResult Inspect(IReadOnlyList<string>? domains = null) =>
            HostsManagedFileEngine.InspectBytes(File.Exists(path) ? File.ReadAllBytes(path) : Array.Empty<byte>(), domains);
        public HostsApplyResult Apply(bool block, IReadOnlyList<string>? domains = null)
        {
            if (!block && FailNextUnblock)
                return new HostsApplyResult(false, false, "INJECTED_UNBLOCK_FAIL", "injected failure");
            return HostsManagedFileEngine.ApplyToFile(path, bak, block, domains);
        }
    }

    private sealed class FakeProcessPort : IProcessTerminator
    {
        public int KillCalls { get; private set; }
        public Task<ProcessStopResult> StopVerifiedClaudeProcessesAsync(IReadOnlyList<string> allowedNames, int graceMs, CancellationToken ct)
        {
            KillCalls++;
            return Task.FromResult(new ProcessStopResult(true, 1, 0, null));
        }
    }

    private sealed class SimpleFakeFirewallPort(string _sid) : IFirewallPlatformPort
    {
        public string Sid => _sid;
        public Task<IReadOnlyList<InstalledAppxCandidate>> ListClaudePackagesAsync(string targetUserSid, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<InstalledAppxCandidate>>(Array.Empty<InstalledAppxCandidate>());
        public Task<(bool Readable, bool AllProfilesEnabled)> CheckFirewallProfilesAsync(CancellationToken ct) => Task.FromResult((true, true));
        public Task<IReadOnlyList<FirewallRuleRecord>> GetActiveRulesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(Array.Empty<FirewallRuleRecord>());
        public Task<IReadOnlyList<FirewallRuleRecord>> GetPersistentRulesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(Array.Empty<FirewallRuleRecord>());
        public Task AddPersistentRuleAsync(FirewallRuleSpec spec, CancellationToken ct) => Task.CompletedTask;
        public Task RemovePersistentRuleAsync(string ruleName, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class HangingFakeFirewallPort(string sid) : IFirewallPlatformPort
    {
        private TaskCompletionSource<IReadOnlyList<InstalledAppxCandidate>> _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _allowSuccess;
        private readonly List<FirewallRuleRecord> _rules = new();
        private readonly string _pkgFull = "Claude_1.2.482.0_x64__pzs8sxrjxfjjc";

        public volatile bool CallStarted;
        public int WriteCalls { get; private set; }

        public void ReleaseHungCall(bool allowFutureSuccess)
        {
            _allowSuccess = allowFutureSuccess;
            _gate.TrySetResult(MakePkg());
        }

        private IReadOnlyList<InstalledAppxCandidate> MakePkg() => new[]
        {
            new InstalledAppxCandidate("Claude", "Claude_pzs8sxrjxfjjc", _pkgFull, "1.2.482.0", "pzs8sxrjxfjjc", "Ok", "Store", false,
                Path.Combine(@"C:\Program Files\WindowsApps", _pkgFull), sid, true, false)
        };

        public Task<IReadOnlyList<InstalledAppxCandidate>> ListClaudePackagesAsync(string targetUserSid, CancellationToken ct)
        {
            CallStarted = true;
            if (_allowSuccess) return Task.FromResult(MakePkg());
            return _gate.Task;
        }

        public Task<(bool Readable, bool AllProfilesEnabled)> CheckFirewallProfilesAsync(CancellationToken ct) => Task.FromResult((true, true));
        public Task<IReadOnlyList<FirewallRuleRecord>> GetActiveRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(_rules.Select(r => r with { IsActiveStore = true }).ToList());
        public Task<IReadOnlyList<FirewallRuleRecord>> GetPersistentRulesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<FirewallRuleRecord>>(_rules.ToList());
        public Task AddPersistentRuleAsync(FirewallRuleSpec s, CancellationToken ct)
        {
            WriteCalls++;
            _rules.Add(new FirewallRuleRecord(s.Name, s.Name, s.Group, s.DisplayName, s.Description, s.Program,
                "Outbound", "Block", "Any", "Any", true, "Any", "Any", "Any", s.RemoteAddresses,
                "Any", "Any", "Any", "NotRequired", "NotRequired", "Any", "Any", "Any", "Block", "", "OK", true, false));
            return Task.CompletedTask;
        }
        public Task RemovePersistentRuleAsync(string ruleName, CancellationToken ct)
        {
            _rules.RemoveAll(r => r.Name == ruleName);
            return Task.CompletedTask;
        }
    }

    private sealed class MutableFakeNetFp(string initial) : INetworkFingerprintProvider
    {
        public string Value { get; set; } = initial;
        public string GetFingerprint(GuardServiceConfig config) => Value;
    }

    private sealed class FakeManualChannel : IManualControlChannel
    {
        private readonly Queue<ManualControlCommand> _q = new();
        public void Enqueue(ManualControlCommand cmd) => _q.Enqueue(cmd);
        public bool TryDequeue(out ManualControlCommand? command)
        {
            if (_q.Count > 0) { command = _q.Dequeue(); return true; }
            command = null;
            return false;
        }
    }

    private sealed class StubSec(HostSecuritySnapshot snap) : IHostSecurityInspector
    {
        public HostSecuritySnapshot Inspect(GuardServiceConfig config, string installDirectory, string configPath) => snap;
    }

    private sealed class StubLegacy(LegacyConflictReport rep) : ILegacyConflictDetector
    {
        public LegacyConflictReport Detect(GuardServiceConfig config) => rep;
    }

    private sealed class MutableLegacyDetector(LegacyConflictStatus status) : ILegacyConflictDetector
    {
        public LegacyConflictStatus Status { get; set; } = status;
        public LegacyConflictReport Detect(GuardServiceConfig config) => new(Status, Array.Empty<string>());
    }
}
