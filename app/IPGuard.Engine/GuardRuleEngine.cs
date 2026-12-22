using System.Net;
using System.Net.Sockets;

namespace IPGuard.Engine;

public enum GuardDecision
{
    Hold,
    Block,
    Clear
}

public sealed class GuardPolicyConfig
{
    public int CheckIntervalSec { get; init; } = 60;
    public int RoundTimeoutSec { get; init; } = 45;
    public int RequestTimeoutSec { get; init; } = 8;
    public int ClaudeTimeoutSec { get; init; } = 10;
    public int KillPollSec { get; init; } = 2;
    public int FirewallCheckSec { get; init; } = 300;
    public int MinSuccessfulProbes { get; init; } = 2;
    public IReadOnlyList<string> RequiredProbes { get; init; } = new[] { "claude" };

    // Fail-closed settings
    public bool FailClosedEnabled { get; init; } = true;
    public int StaleSec { get; init; } = 180;
    public int ConsecutiveFailures { get; init; } = 2;
    public int RetryAfterSec { get; init; } = 12;
    public bool KillOnStale { get; init; } = true;

    // Auto-recover settings
    public bool AutoRecoverEnabled { get; init; } = true;
    public int LeakOkChecks { get; init; } = 3;
    public int LeakMinBlockSec { get; init; } = 120;
    public int UnavailableOkChecks { get; init; } = 2;
    public int UnavailableMinBlockSec { get; init; } = 45;

    // Auxiliary policies
    public bool DnsEnabled { get; init; } = true;
    public int DnsIntervalSec { get; init; } = 180;
    public bool DnsFailOnCn { get; init; } = true;

    public bool WebRtcEnabled { get; init; } = true;
    public int WebRtcIntervalSec { get; init; } = 300;
    public string StunServer { get; init; } = "stun.l.google.com";
    public int StunPort { get; init; } = 19302;
    public int ConfirmMismatch { get; init; } = 2;
    public bool BlockOnMismatch { get; init; } = false;

    public IReadOnlyList<string> AllowedCountries { get; init; } = new[] { "*" };
    public IReadOnlySet<string> SupportedCountries { get; init; } = DefaultSupportedCountries;

    public static readonly HashSet<string> DefaultSupportedCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "AL","DZ","AD","AO","AG","AR","AM","AU","AT","AZ","BS","BH","BD","BB","BE","BZ","BJ","BT","BO","BA",
        "BW","BR","BN","BG","BF","BI","CV","KH","CM","CA","CF","TD","CL","CO","KM","CG","CD","CR","CI","HR",
        "CY","CZ","DK","DJ","DM","DO","EC","EG","SV","GQ","ER","EE","SZ","ET","FJ","FI","FR","GA","GM","GE",
        "DE","GH","GR","GD","GT","GN","GW","GY","HT","HN","HU","IS","IN","ID","IQ","IE","IL","IT","JM","JP",
        "JO","KZ","KE","KI","KW","KG","LA","LV","LB","LS","LR","LY","LI","LT","LU","MG","MW","MY","MV","ML",
        "MT","MH","MR","MU","MX","FM","MD","MC","MN","ME","MA","MZ","NA","NR","NP","NL","NZ","NI","NE","NG",
        "MK","NO","OM","PK","PW","PS","PA","PG","PY","PE","PH","PL","PT","QA","RO","RW","KN","LC","VC","WS",
        "SM","ST","SA","SN","RS","SC","SL","SG","SK","SI","SO","SB","ZA","KR","SS","ES","LK","SD","SR","SE",
        "CH","TW","TJ","TZ","TH","TL","TG","TO","TT","TN","TR","TM","TV","UG","UA","AE","GB","US","UY","UZ",
        "VU","VA","VN","ZM","ZW","PR","GU","VI","AS","MP","GL","FO","RE","GP","MQ","GF","YT","PF","NC","AW",
        "CW","SX","BQ","GI","BM","KY","VG","TC","AI","MS","FK","CK","NU","TK","CX","CC","NF"
    };

    public bool IsCountryAllowed(string? countryCode)
    {
        if (string.IsNullOrWhiteSpace(countryCode)) return false;
        var u = countryCode.Trim().ToUpperInvariant();
        if (u.Length != 2) return false;
        if (AllowedCountries.Contains("*", StringComparer.Ordinal))
            return SupportedCountries.Contains(u);
        return AllowedCountries.Contains(u, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsPublicIpv4(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        if (!IPAddress.TryParse(ip, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            return false;
        if (!string.Equals(parsed.ToString(), ip, StringComparison.Ordinal))
            return false;

        var b = parsed.GetAddressBytes();
        if (b[0] is 0 or 10 or 127 || b[0] >= 224) return false;
        if (b[0] == 169 && b[1] == 254) return false;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
        if (b[0] == 192 && (b[1] == 168 || (b[1] == 0 && b[2] is 0 or 2))) return false;
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false;
        if (b[0] == 198 && (b[1] is 18 or 19 || (b[1] == 51 && b[2] == 100))) return false;
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
        return true;
    }

    public static bool IsIpv6(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) &&
        IPAddress.TryParse(ip, out var parsed) &&
        parsed.AddressFamily == AddressFamily.InterNetworkV6;
}

public sealed class EngineProbeInput
{
    public string Name { get; init; } = string.Empty;
    public string Ip { get; init; } = string.Empty;
    public string Loc { get; init; } = string.Empty;
    public bool Ok { get; init; }
    public bool Fallback { get; init; }
    public bool Recovery { get; init; }
    public int Attempts { get; init; } = 1;
    public long ElapsedMs { get; init; }
    public int? CurlExit { get; init; }
}

public sealed class EngineDnsInput
{
    public bool Enabled { get; init; } = true;
    public string Status { get; init; } = "ok"; // ok | leak | unknown
    public DateTimeOffset Timestamp { get; init; }
    public bool HasServers { get; init; } = true;
    public bool HasBad { get; init; } = false;
}

public sealed class EngineWebRtcInput
{
    public bool Enabled { get; init; } = true;
    public string Status { get; init; } = "protected"; // protected | blocked | leak | unknown
    public string Ip { get; init; } = string.Empty;
    public string Note { get; init; } = string.Empty;
    public DateTimeOffset Timestamp { get; init; }
    public bool RejectVerified { get; init; }
    public bool FirewallVerified { get; init; }
}

public sealed class EngineFirewallInput
{
    public string Status { get; init; } = "ok";
    public DateTimeOffset Timestamp { get; init; }
    public bool Ipv4 { get; init; }
    public bool Ipv6 { get; init; }
    public bool Udp { get; init; }
}

public sealed class EngineVerdictInput
{
    public string RoundId { get; init; } = Guid.NewGuid().ToString("N");
    public string? ActionId { get; init; }
    public DateTimeOffset Timestamp { get; init; }
    public bool Ok { get; init; }
    public bool CriticalOk { get; init; }
    public string Verdict { get; init; } = "unknown"; // pass | fail | unknown
    public string Route { get; init; } = "proxy";
    public IReadOnlyList<EngineProbeInput> Probes { get; init; } = Array.Empty<EngineProbeInput>();
    public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
    public EngineDnsInput? Dns { get; init; }
    public EngineWebRtcInput? WebRtc { get; init; }
}

public sealed class EngineState
{
    public bool Blocked { get; set; }
    public bool Manual { get; set; }
    public DateTimeOffset? Since { get; set; }
    public List<string> Reasons { get; set; } = new();
    public int OkStreak { get; set; }
    public int FailStreak { get; set; }
    public int RecoveryGoal { get; set; }
    public string ActionId { get; set; } = string.Empty;
    public string LastRoundId { get; set; } = string.Empty;
    public DateTimeOffset? LastCheck { get; set; }
    public DateTimeOffset? LastComplete { get; set; }
    public DateTimeOffset? LastVerified { get; set; }
    public bool LastVerdictOk { get; set; }
    public bool CriticalOk { get; set; }
    public bool PendingClear { get; set; }
    public string Verdict { get; set; } = "unknown";
    public string Route { get; set; } = string.Empty;
    public string Enforcement { get; set; } = "clear"; // clear | pending | blocked | error
    public string EnforcementError { get; set; } = string.Empty;
    public List<string> LastProblems { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public List<EngineProbeInput> Probes { get; set; } = new();
    public EngineDnsInput? Dns { get; set; }
    public EngineWebRtcInput? WebRtc { get; set; }
    public EngineFirewallInput? Firewall { get; set; }
}

public readonly record struct RecoveryPolicy(int Goal, int MinBlockSeconds);

public readonly record struct InFlightProbeJob(DateTimeOffset StartedAt, int LimitSeconds, string ActionId);

/// <summary>
/// Pure, deterministic C# port of IP-Guard 2.3.1 circuit-breaker rule engine (runtime.ps1 / checks.ps1).
/// Operates strictly in memory without touching OS hosts, processes, network, or firewall.
/// </summary>
public sealed class GuardRuleEngine
{
    private readonly GuardPolicyConfig _cfg;
    private readonly bool _allowDocumentationIps;

    /// <param name="allowDocumentationIps">
    /// Optional flag for offline replay with RFC 5737 synthetic documentation IPs (e.g. 203.0.113.x).
    /// Production/unit test default is false, matching Test-IsPublicIp in checks.ps1.
    /// </param>
    public GuardRuleEngine(GuardPolicyConfig? config = null, bool allowDocumentationIps = false)
    {
        _cfg = config ?? new GuardPolicyConfig();
        _allowDocumentationIps = allowDocumentationIps;
    }

    public GuardPolicyConfig Config => _cfg;

    public bool IsAvailabilityBlock(EngineState state)
    {
        if (state.Manual || state.Reasons.Count == 0)
            return false;

        foreach (var r in state.Reasons)
        {
            if (!(r.StartsWith("CLAUDE_UNREACHABLE:", StringComparison.Ordinal) ||
                  r.StartsWith("STALE:", StringComparison.Ordinal) ||
                  r.StartsWith("TUNNEL_DOWN:", StringComparison.Ordinal)))
            {
                return false;
            }
        }
        return true;
    }

    public RecoveryPolicy GetRecoveryPolicy(EngineState state)
    {
        int goal = Math.Max(1, _cfg.LeakOkChecks);
        int seconds = Math.Max(0, _cfg.LeakMinBlockSec);
        if (IsAvailabilityBlock(state) && _cfg.UnavailableOkChecks >= 2 && _cfg.UnavailableMinBlockSec > 0)
        {
            goal = _cfg.UnavailableOkChecks;
            seconds = _cfg.UnavailableMinBlockSec;
        }
        return new RecoveryPolicy(goal, seconds);
    }

    public int GetProbeRetryDelaySeconds()
    {
        if (_cfg.RetryAfterSec < 1) return 12;
        return Math.Clamp(_cfg.RetryAfterSec, 3, 30);
    }

    public bool IsVerifiedReject(EngineWebRtcInput? sample)
    {
        if (sample is null) return false;
        return sample.Enabled &&
               sample.Status == "blocked" &&
               sample.Note == "clash-reject" &&
               sample.Ip.Length == 0 &&
               sample.RejectVerified &&
               sample.FirewallVerified &&
               _cfg.StunServer == "stun.l.google.com" &&
               _cfg.StunPort == 19302;
    }

    public bool IsInFlightGraceAllowed(EngineState state, InFlightProbeJob? job, DateTimeOffset now)
    {
        if (job is null) return false;
        double age = GetAgeSeconds(state.LastVerified, now);
        int limit = _cfg.StaleSec;

        if (state.FailStreak != 1 ||
            age <= limit ||
            age > limit + _cfg.RoundTimeoutSec ||
            state.Enforcement != "clear" ||
            state.Firewall is null ||
            state.Firewall.Status != "ok" ||
            state.LastProblems.Count > 0 ||
            state.Verdict != "unknown" ||
            !string.Equals(state.ActionId, job.Value.ActionId, StringComparison.Ordinal))
        {
            return false;
        }

        double elapsed = (now - job.Value.StartedAt).TotalSeconds;
        if (elapsed < 0 || elapsed > job.Value.LimitSeconds)
            return false;

        double fwAge = GetAgeSeconds(state.Firewall.Timestamp, now);
        if (fwAge < -5 || fwAge > _cfg.FirewallCheckSec + 30)
            return false;

        if (!(state.Firewall.Ipv4 && state.Firewall.Ipv6 && state.Firewall.Udp))
            return false;

        foreach (var w in state.Warnings)
        {
            bool allowed = w == "PROBE_FAIL: claude" ||
                           w.StartsWith("COVERAGE:", StringComparison.Ordinal) ||
                           w.StartsWith("CLAUDE_RETRY:", StringComparison.Ordinal);
            if (!allowed) return false;
        }

        if (_cfg.DnsEnabled && (state.Dns is null || state.Dns.Status != "ok"))
            return false;

        if (_cfg.WebRtcEnabled && (state.WebRtc is null || (state.WebRtc.Status != "protected" && !IsVerifiedReject(state.WebRtc))))
            return false;

        var good = state.Probes.Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip) && !p.Fallback).ToList();
        return good.Count >= 2 && good.Select(p => p.Ip).Distinct(StringComparer.Ordinal).Count() == 1;
    }

    public GuardDecision EvaluateWatchdogStale(EngineState state, DateTimeOffset startedAt, DateTimeOffset now, InFlightProbeJob? activeJob = null)
    {
        if (state.Blocked || !_cfg.FailClosedEnabled || !_cfg.KillOnStale)
            return GuardDecision.Hold;

        double age = GetAgeSeconds(state.LastVerified, now);
        if ((now - startedAt).TotalSeconds > _cfg.StaleSec && (age > _cfg.StaleSec || age < -5))
        {
            if (IsInFlightGraceAllowed(state, activeJob, now))
                return GuardDecision.Hold;

            state.Reasons = new List<string> { "STALE: 关键出口长时间未完成验证" };
            state.OkStreak = 0;
            state.Verdict = "unknown";
            state.LastVerdictOk = false;
            state.RecoveryGoal = GetRecoveryPolicy(state).Goal;
            return GuardDecision.Block;
        }

        return GuardDecision.Hold;
    }

    public void ApplyManualLock(EngineState state, bool block, DateTimeOffset now)
    {
        state.Manual = block;
        state.OkStreak = 0;
        state.FailStreak = 0;
        state.Verdict = "unknown";
        state.LastVerdictOk = false;
        state.ActionId = Guid.NewGuid().ToString("N");
        if (block)
        {
            state.Blocked = true;
            state.Reasons = new List<string> { "MANUAL" };
            state.Since = now;
            state.RecoveryGoal = GetRecoveryPolicy(state).Goal;
        }
        else
        {
            state.Blocked = false;
            state.Reasons = new List<string>();
            state.Since = null;
            state.RecoveryGoal = 0;
        }
    }

    public GuardDecision EvaluateRound(EngineState state, EngineVerdictInput verdict, DateTimeOffset now)
    {
        // Discard duplicate round IDs (in-round retries share one RoundId).
        if (!string.IsNullOrEmpty(verdict.RoundId) && string.Equals(verdict.RoundId, state.LastRoundId, StringComparison.Ordinal))
            return GuardDecision.Hold;

        // Discard late results initiated before a state-changing action (manual lock / watchdog block / network reset).
        if (verdict.ActionId is not null && !string.Equals(verdict.ActionId, state.ActionId, StringComparison.Ordinal))
            return GuardDecision.Hold;

        // Discard strictly out-of-order older rounds so a delayed worker never rewinds newer observations.
        if (state.LastCheck.HasValue && verdict.Timestamp < state.LastCheck.Value)
            return GuardDecision.Hold;

        if (!string.IsNullOrEmpty(verdict.RoundId))
            state.LastRoundId = verdict.RoundId;

        bool sameRoute = string.Equals(state.Route, verdict.Route, StringComparison.Ordinal);
        double previousAge = GetAgeSeconds(state.LastComplete, now);

        state.LastCheck = verdict.Timestamp;
        state.LastComplete = now;
        state.LastProblems = new List<string>(verdict.Problems);
        state.Warnings = new List<string>(verdict.Warnings);
        state.Route = verdict.Route;
        state.Probes = new List<EngineProbeInput>(verdict.Probes);
        state.Dns = verdict.Dns;
        state.WebRtc = verdict.WebRtc;
        state.Verdict = verdict.Verdict;
        state.CriticalOk = verdict.CriticalOk;

        var primaryOkNames = verdict.Probes
            .Where(p => p.Ok && !p.Fallback)
            .Select(p => p.Name)
            .Distinct(StringComparer.Ordinal)
            .ToHashSet(StringComparer.Ordinal);

        bool criticalMissing = primaryOkNames.Count < Math.Max(2, _cfg.MinSuccessfulProbes) ||
                               !primaryOkNames.Contains("claude");
        foreach (var req in _cfg.RequiredProbes)
        {
            if (!primaryOkNames.Contains(req))
                criticalMissing = true;
        }

        double age = GetAgeSeconds(verdict.Timestamp, now);

        if (state.Verdict == "pass")
        {
            bool invalid = !verdict.Ok || !verdict.CriticalOk || criticalMissing || age < -5 || age > _cfg.StaleSec;

            if (_cfg.DnsEnabled)
            {
                var dns = verdict.Dns;
                double sec = dns is null ? 1e9 : GetAgeSeconds(dns.Timestamp, now);
                bool verified = dns is not null && dns.Enabled && dns.Status == "ok" && dns.HasServers && !dns.HasBad;
                if (!verified || sec < -5 || sec > _cfg.DnsIntervalSec || (state.Blocked && sec > age + 1))
                    invalid = true;
            }

            if (_cfg.WebRtcEnabled)
            {
                var wr = verdict.WebRtc;
                double sec = wr is null ? 1e9 : GetAgeSeconds(wr.Timestamp, now);
                var okIps = verdict.Probes.Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip)).Select(p => p.Ip).ToHashSet(StringComparer.Ordinal);
                bool verified = wr is not null && wr.Enabled && wr.Status == "protected" && !string.IsNullOrEmpty(wr.Ip) && okIps.Contains(wr.Ip);
                if (!verified) verified = IsVerifiedReject(wr);
                if (!verified || sec < -5 || sec > _cfg.WebRtcIntervalSec || (state.Blocked && sec > age + 1))
                    invalid = true;
            }

            var addresses = verdict.Probes.Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip)).Select(p => p.Ip).Distinct(StringComparer.Ordinal).ToList();
            bool hasOkWithoutIp = verdict.Probes.Any(p => p.Ok && string.IsNullOrEmpty(p.Ip));
            if (addresses.Count != 1 || !IsAllowedPublicExitIp(addresses[0]) || hasOkWithoutIp)
                invalid = true;

            if (invalid)
            {
                state.Verdict = "unknown";
                state.Warnings.Add("INCOMPLETE: 检测项缺失或过期");
            }
        }

        if (verdict.Problems.Count > 0)
            state.Verdict = "fail";

        state.LastVerdictOk = state.Verdict == "pass";
        if (verdict.CriticalOk && !criticalMissing && age >= -5 && age <= _cfg.StaleSec)
            state.LastVerified = state.LastComplete;

        bool allDown = verdict.Problems.Count == 1 && verdict.Problems[0].StartsWith("TUNNEL_DOWN", StringComparison.Ordinal);
        bool confirmedLeak = verdict.Problems.Count > 0 && !allDown;
        bool fresh = age >= -5 && age <= _cfg.StaleSec;
        bool noClaude = verdict.Probes.Any(p => p.Name == "claude" && !p.Ok && !p.Fallback) && !primaryOkNames.Contains("claude");
        bool loss = fresh && !confirmedLeak && (allDown || noClaude);

        if (!sameRoute || previousAge > _cfg.StaleSec || previousAge < -5)
            state.FailStreak = 0;

        int threshold = Math.Max(1, _cfg.ConsecutiveFailures);
        state.FailStreak = loss ? Math.Min(threshold, state.FailStreak + 1) : 0;

        if (!state.LastVerdictOk)
        {
            state.OkStreak = 0;
            if (confirmedLeak)
            {
                // A real leak overrides the short availability recovery policy, even during an outage.
                if (state.Blocked && IsAvailabilityBlock(state))
                    state.Since = state.LastComplete;
                if (!state.Manual)
                    state.Reasons = new List<string>(verdict.Problems);
                state.RecoveryGoal = GetRecoveryPolicy(state).Goal;
                if (!state.Blocked || state.PendingClear)
                    return GuardDecision.Block;
                return GuardDecision.Hold;
            }

            if (!loss || state.Blocked)
                return GuardDecision.Hold;

            if (state.FailStreak < threshold)
            {
                var next = _cfg.RetryAfterSec > 0
                    ? $"{GetProbeRetryDelaySeconds()} 秒后独立复检"
                    : "下个常规检测周期复检";
                state.Warnings.Add($"CLAUDE_RETRY: Claude 出口未确认，{next}（{state.FailStreak}/{threshold}）");
                return GuardDecision.Hold;
            }

            state.Verdict = "fail";
            if (allDown)
            {
                state.Reasons = new List<string>(verdict.Problems);
            }
            else
            {
                state.Reasons = new List<string> { $"CLAUDE_UNREACHABLE: Claude 出口连续 {threshold} 轮无法验证，已触发保护" };
                state.LastProblems = new List<string>(state.Reasons);
            }
            state.RecoveryGoal = GetRecoveryPolicy(state).Goal;
            return GuardDecision.Block;
        }

        if (!state.Blocked || state.Manual)
        {
            state.OkStreak = 0;
            return GuardDecision.Hold;
        }

        state.Since ??= state.LastComplete;
        if (GetAgeSeconds(state.Since, now) < age)
        {
            state.OkStreak = 0;
            return GuardDecision.Hold;
        }

        state.OkStreak++;
        var policy = GetRecoveryPolicy(state);
        state.RecoveryGoal = policy.Goal;
        if (_cfg.AutoRecoverEnabled && state.OkStreak >= policy.Goal && GetAgeSeconds(state.Since, now) >= policy.MinBlockSeconds)
            return GuardDecision.Clear;

        return GuardDecision.Hold;
    }

    private bool IsAllowedPublicExitIp(string ip)
    {
        if (GuardPolicyConfig.IsPublicIpv4(ip))
            return true;
        if (_allowDocumentationIps && (ip.StartsWith("203.0.113.", StringComparison.Ordinal) || ip.StartsWith("198.51.100.", StringComparison.Ordinal)))
            return true;
        return false;
    }

    public static double GetAgeSeconds(DateTimeOffset? ts, DateTimeOffset now) =>
        ts.HasValue ? (now - ts.Value).TotalSeconds : 1e9;
}
