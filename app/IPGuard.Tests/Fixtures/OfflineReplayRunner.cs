using IPGuard.Core.Models;

namespace IPGuard.Engine;

public sealed record SimulatedExecutionLog(
    DateTimeOffset Timestamp,
    string Operation,
    string Origin,
    string Detail);

/// <summary>
/// Execution boundary for future IP-Guard 3.0 service.
/// In 3.0 Preview, ONLY SimulatedGuardExecutor is provided — zero OS side effects.
/// </summary>
public interface IGuardExecutor
{
    bool IsSimulationOnly { get; }
    bool HostsBlocked { get; }
    int SimulatedProcessKills { get; }
    IReadOnlyList<SimulatedExecutionLog> Logs { get; }

    void ApplyBlock(string origin, IReadOnlyList<string> reasons, DateTimeOffset now);
    void ApplyUnblock(string origin, DateTimeOffset now);
}

public sealed class SimulatedGuardExecutor : IGuardExecutor
{
    private readonly List<SimulatedExecutionLog> _logs = new();

    public bool IsSimulationOnly => true;
    public bool HostsBlocked { get; private set; }
    public int SimulatedProcessKills { get; private set; }
    public IReadOnlyList<SimulatedExecutionLog> Logs => _logs;

    public void ApplyBlock(string origin, IReadOnlyList<string> reasons, DateTimeOffset now)
    {
        HostsBlocked = true;
        SimulatedProcessKills++;
        var reasonText = reasons.Count > 0 ? string.Join(" | ", reasons) : "PROTECT";
        _logs.Add(new SimulatedExecutionLog(now, "SIM_BLOCK", origin, $"[模拟] 写入 hosts 受管段并终止目标进程 · {reasonText}"));
    }

    public void ApplyUnblock(string origin, DateTimeOffset now)
    {
        HostsBlocked = false;
        _logs.Add(new SimulatedExecutionLog(now, "SIM_UNBLOCK", origin, "[模拟] 移除 hosts 受管段并核对回读"));
    }
}

public sealed record ReplayStepResult(
    int StepIndex,
    string TimeOffsetLabel,
    string InputSummary,
    string Verdict,
    string Decision,
    bool BlockedAfter,
    int FailStreak,
    int OkStreak,
    int RecoveryGoal,
    string ExecutorNote);

public sealed record ReplayScenarioResult(
    string ScenarioId,
    string Title,
    string Description,
    IReadOnlyList<ReplayStepResult> Steps,
    IReadOnlyList<FirewallPlanItem> FirewallPlan,
    string FinalSummary);

public static class OfflineReplayRunner
{
    public static IReadOnlyList<(string Id, string Title, string Subtitle)> BuiltInScenarios { get; } = new[]
    {
        ("leak_instant", "真实泄露立即熔断（IP_MISMATCH）", "验证出口不一致当轮立即熔断，并要求满 120 秒且连续 3 轮完整通过才解除"),
        ("outage_two_rounds", "连续两轮失联熔断与快速恢复", "验证第 1 轮 Claude 缺测进入 12s 复检，第 2 轮熔断，满 45 秒且连续 2 轮通过自动恢复"),
        ("jitter_recover", "单轮 Claude 抖动不误熔断", "验证首次缺测仅触发 CLAUDE_RETRY，独立复检通过后 failStreak 清零"),
        ("manual_lock", "手动熔断锁定免疫自动解封", "验证手动锁定后即使连续多轮通过也不会自动解除"),
        ("firewall_upgrade", "Claude Desktop 版本升级补规则计划", "模拟 WindowsApps 新版本路径核验、补齐 IPv4/IPv6 非回环阻断规则与修改规则保护")
    };

    public static ReplayScenarioResult RunBuiltInScenario(string scenarioId)
    {
        var baseTime = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.FromHours(8));
        var engine = new GuardRuleEngine(new GuardPolicyConfig(), allowDocumentationIps: true);
        var exec = new SimulatedGuardExecutor();
        var state = new EngineState();
        var steps = new List<ReplayStepResult>();

        void RunStep(int idx, TimeSpan offset, string desc, EngineVerdictInput input)
        {
            var t = baseTime + offset;
            int beforeLogs = exec.Logs.Count;
            var d = engine.EvaluateRound(state, input, t);
            if (d == GuardDecision.Block)
            {
                state.Blocked = true;
                state.Since ??= t;
                state.Enforcement = "blocked";
                exec.ApplyBlock("auto", state.Reasons, t);
            }
            else if (d == GuardDecision.Clear)
            {
                state.Blocked = false;
                state.Since = null;
                state.Reasons.Clear();
                state.OkStreak = 0;
                state.Enforcement = "clear";
                exec.ApplyUnblock("auto", t);
            }

            var note = exec.Logs.Count > beforeLogs
                ? exec.Logs[^1].Detail
                : (state.Warnings.Count > 0 ? state.Warnings[^1] : "保持现状（仅内存模拟）");

            steps.Add(new ReplayStepResult(
                idx,
                $"+{(int)offset.TotalSeconds}s",
                desc,
                state.Verdict,
                d.ToString().ToLowerInvariant(),
                state.Blocked,
                state.FailStreak,
                state.OkStreak,
                state.RecoveryGoal,
                note));
        }

        if (scenarioId == "leak_instant")
        {
            RunStep(1, TimeSpan.FromSeconds(0), "初始健康巡检（4/4 同出口 DE）", MakePass(baseTime));
            RunStep(2, TimeSpan.FromSeconds(60), "检测到出口分裂（IP_MISMATCH）", MakeLeak(baseTime.AddSeconds(60), "IP_MISMATCH: 出口不一致 claude, cn"));
            RunStep(3, TimeSpan.FromSeconds(100), "复检通过 #1（已熔断 40s < 120s）", MakePass(baseTime.AddSeconds(100)));
            RunStep(4, TimeSpan.FromSeconds(140), "复检通过 #2（已熔断 80s < 120s）", MakePass(baseTime.AddSeconds(140)));
            RunStep(5, TimeSpan.FromSeconds(170), "复检通过 #3（已熔断 110s < 120s，仍锁定）", MakePass(baseTime.AddSeconds(170)));
            RunStep(6, TimeSpan.FromSeconds(185), "复检通过 #4（满 125s >= 120s 且 >=3 轮）", MakePass(baseTime.AddSeconds(185)));
            return new ReplayScenarioResult(scenarioId, "真实泄露立即熔断（IP_MISMATCH）",
                "出口不一致无需等待第二次失败即触发熔断，严格满足 120 秒最短封禁与 3 轮完整通过才解除。",
                steps, Array.Empty<FirewallPlanItem>(),
                $"共执行 {steps.Count} 轮模拟：1 次模拟熔断，1 次模拟自动解封，全程未触碰真实系统。");
        }

        if (scenarioId == "outage_two_rounds")
        {
            RunStep(1, TimeSpan.FromSeconds(0), "健康巡检通过", MakePass(baseTime));
            RunStep(2, TimeSpan.FromSeconds(60), "第 1 轮 Claude 缺测（其他 3 路正常）", MakeClaudeMissing(baseTime.AddSeconds(60)));
            RunStep(3, TimeSpan.FromSeconds(72), "12s 独立复检：第 2 轮 Claude 仍缺测", MakeClaudeMissing(baseTime.AddSeconds(72)));
            RunStep(4, TimeSpan.FromSeconds(95), "恢复通过 #1（已熔断 23s < 45s）", MakePass(baseTime.AddSeconds(95)));
            RunStep(5, TimeSpan.FromSeconds(105), "恢复通过 #2（已熔断 33s < 45s，等待时长满足）", MakePass(baseTime.AddSeconds(105)));
            RunStep(6, TimeSpan.FromSeconds(120), "恢复通过 #3（满 48s >= 45s 且 >=2 轮）", MakePass(baseTime.AddSeconds(120)));
            return new ReplayScenarioResult(scenarioId, "连续两轮失联熔断与快速恢复",
                "仅可用性缺失采用 2 轮确认 + 45 秒/2 轮恢复策略，避免单次网络抖动误杀。",
                steps, Array.Empty<FirewallPlanItem>(),
                $"共执行 {steps.Count} 轮模拟：第 2 轮缺测触发熔断，48s 后自动解除。");
        }

        if (scenarioId == "jitter_recover")
        {
            RunStep(1, TimeSpan.FromSeconds(0), "健康巡检通过", MakePass(baseTime));
            RunStep(2, TimeSpan.FromSeconds(60), "单轮 Claude 探测超时（attempts=2 仍计 1 轮）", MakeClaudeMissing(baseTime.AddSeconds(60)));
            RunStep(3, TimeSpan.FromSeconds(72), "12s 独立复检全部恢复正常", MakePass(baseTime.AddSeconds(72)));
            return new ReplayScenarioResult(scenarioId, "单轮 Claude 抖动不误熔断",
                "单轮内重试 2 次仍只算 1 次失败轮次；12 秒复检通过后立即清零 failStreak。",
                steps, Array.Empty<FirewallPlanItem>(),
                "全程 0 次熔断，failStreak 已安全清零。");
        }

        if (scenarioId == "manual_lock")
        {
            RunStep(1, TimeSpan.FromSeconds(0), "健康巡检通过", MakePass(baseTime));
            engine.ApplyManualLock(state, true, baseTime.AddSeconds(15));
            exec.ApplyBlock("manual", state.Reasons, baseTime.AddSeconds(15));
            steps.Add(new ReplayStepResult(2, "+15s", "用户手动触发一键熔断锁定", "unknown", "block", true, 0, 0, 3, exec.Logs[^1].Detail));
            RunStep(3, TimeSpan.FromSeconds(150), "连续通过 #1（已过 135s，手动锁不解封）", MakePass(baseTime.AddSeconds(150)));
            RunStep(4, TimeSpan.FromSeconds(210), "连续通过 #2（手动锁继续保持）", MakePass(baseTime.AddSeconds(210)));
            RunStep(5, TimeSpan.FromSeconds(270), "连续通过 #3（手动锁继续保持）", MakePass(baseTime.AddSeconds(270)));
            return new ReplayScenarioResult(scenarioId, "手动熔断锁定免疫自动解封",
                "手动熔断后自动巡检不会覆盖用户锁定意图，直到人工解除。",
                steps, Array.Empty<FirewallPlanItem>(),
                "经过 3 轮健康通过仍保持手动锁定状态，符合 2.3.1 规范。");
        }

        // firewall_upgrade
        var store = new Dictionary<string, SimulatedFirewallRule>(StringComparer.Ordinal);
        var key = FirewallRulePlanner.ComputeRuleKey(@"C:\Example\IP-Guard");
        var v1 = new FirewallPackageTarget("Claude", "Claude_pzs8sxrjxfjjc", "Claude_1.2.480.0_x64__pzs8sxrjxfjjc",
            "1.2.480.0", "pzs8sxrjxfjjc", "Ok", "Store", false,
            @"C:\Program Files\WindowsApps\Claude_1.2.480.0_x64__pzs8sxrjxfjjc", true, false);
        var v2 = new FirewallPackageTarget("Claude", "Claude_pzs8sxrjxfjjc", "Claude_1.2.482.0_x64__pzs8sxrjxfjjc",
            "1.2.482.0", "pzs8sxrjxfjjc", "Ok", "Store", false,
            @"C:\Program Files\WindowsApps\Claude_1.2.482.0_x64__pzs8sxrjxfjjc", true, false);

        var r1 = FirewallRulePlanner.PlanOrSimulateApply(key, v1, store, applyToSimulator: true);
        var r2 = FirewallRulePlanner.PlanOrSimulateApply(key, v2, store, applyToSimulator: false);
        var r3 = FirewallRulePlanner.PlanOrSimulateApply(key, v2, store, applyToSimulator: true);
        var allPlan = r1.Actions.Concat(r2.Actions).Concat(r3.Actions).ToList();

        steps.Add(new ReplayStepResult(1, "v1.2.480", "首次模拟应用旧版本规则", "ok", "sim_add", false, 0, 0, 0, r1.Summary));
        steps.Add(new ReplayStepResult(2, "v1.2.482", "检测到 Claude Desktop 升级（预览计划）", "missing", "plan", false, 0, 0, 0, r2.Summary));
        steps.Add(new ReplayStepResult(3, "v1.2.482", "模拟为新路径补齐 IPv4 + IPv6 非回环阻断规则", "ok", "sim_add", false, 0, 0, 0, r3.Summary));

        return new ReplayScenarioResult("firewall_upgrade", "Claude Desktop 版本升级补规则计划",
            "在纯内存模拟存储中演示 WindowsApps 精确路径核验、非回环 IPv4/IPv6 出站阻断补齐与旧规则保留。",
            steps, allPlan,
            $"模拟存储共维护 {store.Count} 条规则（覆盖 v1.2.480 与 v1.2.482），零真实防火墙操作。");
    }

    /// <summary>
    /// Replays read-only historical rounds (strictly separate from displayed state) through the C# rule engine.
    /// </summary>
    public static ReplayScenarioResult ReplayHistoryRounds(IReadOnlyList<RoundRecord> historyRounds, int maxRecent = 24)
    {
        var engine = new GuardRuleEngine(new GuardPolicyConfig(), allowDocumentationIps: true);
        var exec = new SimulatedGuardExecutor();
        var state = new EngineState();
        var steps = new List<ReplayStepResult>();

        var recent = historyRounds.OrderBy(r => r.Timestamp).TakeLast(maxRecent).ToList();
        if (recent.Count == 0)
        {
            return new ReplayScenarioResult("history_replay", "历史逐轮记录离线回放",
                "当前数据源没有可用的 rounds.jsonl 逐轮记录可供回放。",
                steps, Array.Empty<FirewallPlanItem>(), "暂无历史轮次。");
        }

        var firstTs = recent[0].Timestamp;
        int idx = 0;
        foreach (var r in recent)
        {
            idx++;
            var problems = new List<string>();
            var warnings = new List<string>();
            foreach (var code in r.Codes)
            {
                if (code is "TUNNEL_DOWN" or "IP_MISMATCH" or "IPV6_EXIT" or "GEO" or "DNS_LEAK" or "WEBRTC_LEAK")
                    problems.Add($"{code}: 历史回放事件");
                else
                    warnings.Add($"{code}: 历史回放提示");
            }

            // Synthesize canonical probe IPs purely from pass/fail tokens (rounds.jsonl intentionally has no IPs)
            var probes = r.Probes.Select(p => new EngineProbeInput
            {
                Name = p.Name,
                Ok = p.Ok,
                Fallback = p.Fallback,
                Attempts = p.Attempts,
                ElapsedMs = p.ElapsedMs,
                CurlExit = p.CurlExit,
                Ip = p.Ok ? "203.0.113.42" : string.Empty,
                Loc = p.Ok ? "DE" : string.Empty
            }).ToList();

            var input = new EngineVerdictInput
            {
                RoundId = $"hist-{idx}",
                Timestamp = r.Timestamp,
                Ok = r.Verdict == "pass",
                CriticalOk = r.Verdict == "pass",
                Verdict = r.Verdict,
                Route = r.Route,
                Probes = probes,
                Problems = problems,
                Warnings = warnings,
                Dns = new EngineDnsInput { Enabled = true, Status = r.Dns, Timestamp = r.Timestamp, HasServers = r.Dns == "ok", HasBad = r.Dns == "leak" },
                WebRtc = r.Stun == "blocked"
                    ? new EngineWebRtcInput { Enabled = true, Status = "blocked", Note = "clash-reject", Ip = string.Empty, Timestamp = r.Timestamp, RejectVerified = true, FirewallVerified = true }
                    : new EngineWebRtcInput { Enabled = true, Status = r.Stun, Ip = r.Stun == "protected" ? "203.0.113.42" : string.Empty, Timestamp = r.Timestamp }
            };

            int before = exec.Logs.Count;
            var d = engine.EvaluateRound(state, input, r.Timestamp);
            if (d == GuardDecision.Block)
            {
                state.Blocked = true;
                state.Since ??= r.Timestamp;
                exec.ApplyBlock("auto", state.Reasons, r.Timestamp);
            }
            else if (d == GuardDecision.Clear)
            {
                state.Blocked = false;
                state.Since = null;
                state.Reasons.Clear();
                state.OkStreak = 0;
                exec.ApplyUnblock("auto", r.Timestamp);
            }

            var note = exec.Logs.Count > before ? exec.Logs[^1].Detail : "规则引擎推演：保持状态";
            var okCount = r.Probes.Count(p => p.Ok);
            steps.Add(new ReplayStepResult(
                idx,
                r.Timestamp.ToLocalTime().ToString("MM-dd HH:mm"),
                $"历史轮次 {r.Verdict}（探针 {okCount}/{r.Probes.Count} · {string.Join(",", r.Codes.DefaultIfEmpty("OK"))}）",
                state.Verdict,
                d.ToString().ToLowerInvariant(),
                state.Blocked,
                state.FailStreak,
                state.OkStreak,
                state.RecoveryGoal,
                note));
        }

        return new ReplayScenarioResult("history_replay", "历史逐轮记录离线回放",
            $"基于当前加载的最近 {recent.Count} 轮 rounds.jsonl 脱敏记录，在内存沙箱中独立推演 3.0 规则引擎决策（不影响显示历史）。",
            steps, Array.Empty<FirewallPlanItem>(),
            $"回放完成：共 {steps.Count} 轮，模拟触发 {exec.Logs.Count(l => l.Operation == "SIM_BLOCK")} 次熔断、{exec.Logs.Count(l => l.Operation == "SIM_UNBLOCK")} 次解除。");
    }

    private static EngineVerdictInput MakePass(DateTimeOffset ts) => new()
    {
        Timestamp = ts,
        Ok = true,
        CriticalOk = true,
        Verdict = "pass",
        Route = "proxy",
        Probes = new[]
        {
            new EngineProbeInput { Name = "cloudflare", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 420 },
            new EngineProbeInput { Name = "claude", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 680 },
            new EngineProbeInput { Name = "openai", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 530 },
            new EngineProbeInput { Name = "cn", Ip = "203.0.113.42", Loc = "", Ok = true, ElapsedMs = 810 }
        },
        Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = ts, HasServers = true },
        WebRtc = new EngineWebRtcInput { Enabled = true, Status = "blocked", Note = "clash-reject", Ip = "", Timestamp = ts, RejectVerified = true, FirewallVerified = true }
    };

    private static EngineVerdictInput MakeClaudeMissing(DateTimeOffset ts) => new()
    {
        Timestamp = ts,
        Ok = false,
        CriticalOk = false,
        Verdict = "unknown",
        Route = "proxy",
        Warnings = new[] { "PROBE_FAIL: claude", "COVERAGE: 主探针不足，缺失必需项 claude" },
        Probes = new[]
        {
            new EngineProbeInput { Name = "cloudflare", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 410 },
            new EngineProbeInput { Name = "claude", Ip = "", Loc = "", Ok = false, Attempts = 2, ElapsedMs = 10200, CurlExit = 28 },
            new EngineProbeInput { Name = "openai", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 520 },
            new EngineProbeInput { Name = "cn", Ip = "203.0.113.42", Loc = "", Ok = true, ElapsedMs = 790 }
        },
        Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = ts, HasServers = true },
        WebRtc = new EngineWebRtcInput { Enabled = true, Status = "blocked", Note = "clash-reject", Ip = "", Timestamp = ts, RejectVerified = true, FirewallVerified = true }
    };

    private static EngineVerdictInput MakeLeak(DateTimeOffset ts, string problem) => new()
    {
        Timestamp = ts,
        Ok = false,
        CriticalOk = false,
        Verdict = "fail",
        Route = "proxy",
        Problems = new[] { problem },
        Probes = new[]
        {
            new EngineProbeInput { Name = "cloudflare", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 430 },
            new EngineProbeInput { Name = "claude", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 690 },
            new EngineProbeInput { Name = "openai", Ip = "203.0.113.42", Loc = "DE", Ok = true, ElapsedMs = 540 },
            new EngineProbeInput { Name = "cn", Ip = "198.51.100.88", Loc = "CN", Ok = true, ElapsedMs = 140 }
        },
        Dns = new EngineDnsInput { Enabled = true, Status = "ok", Timestamp = ts, HasServers = true },
        WebRtc = new EngineWebRtcInput { Enabled = true, Status = "protected", Ip = "203.0.113.42", Timestamp = ts }
    };
}
