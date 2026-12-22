namespace IPGuard.Core.Models;

public enum DataSourceMode
{
    RealManual,
    ProductionService
}

public enum GuardHealthLevel
{
    Healthy,
    Warning,
    Blocked,
    Error,
    NoData
}

public enum HeartbeatHealth
{
    Healthy,
    Stale,
    Missing,
    Unreadable
}

public enum DataFileStatus
{
    Ok,
    Missing,
    Corrupt,
    Partial,
    TooLarge,
    UnsafePath
}

public sealed class ProbeSample
{
    public string Name { get; init; } = string.Empty;
    public string Ip { get; init; } = string.Empty;
    public string Loc { get; init; } = string.Empty;
    public bool Ok { get; init; }
    public string Path { get; init; } = string.Empty;
    public bool Fallback { get; init; }
    public bool Recovery { get; init; }
    public int Attempts { get; init; }
    public long ElapsedMs { get; init; }
    public int? CurlExit { get; init; }
}

public sealed class DnsSample
{
    public DateTimeOffset? Timestamp { get; init; }
    public bool Enabled { get; init; }
    public string Status { get; init; } = "unknown";
    public int ServerCount { get; init; }
    public int BadCount { get; init; }
    public int GeoMissing { get; init; }
    public string Note { get; init; } = string.Empty;
    public IReadOnlyList<string> Servers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> BadEntries { get; init; } = Array.Empty<string>();
}

public sealed class WebRtcSample
{
    public DateTimeOffset? Timestamp { get; init; }
    public bool Enabled { get; init; }
    public string Status { get; init; } = "unknown";
    public string Ip { get; init; } = string.Empty;
    public string Note { get; init; } = string.Empty;
    public int MismatchCount { get; init; }
    public bool RejectVerified { get; init; }
    public bool FirewallVerified { get; init; }
}

public sealed class FirewallAuditRecord
{
    public string Status { get; init; } = "unknown";
    public string Version { get; init; } = string.Empty;
    public string Note { get; init; } = string.Empty;
    public bool Ipv4 { get; init; }
    public bool Ipv6 { get; init; }
    public bool Udp { get; init; }
    public DateTimeOffset? Timestamp { get; init; }
    public DataFileStatus FileStatus { get; init; } = DataFileStatus.Missing;
}

public sealed class HeartbeatRecord
{
    public string Mode { get; init; } = string.Empty;
    public DateTimeOffset? Timestamp { get; init; }
    public DateTimeOffset? StartedAt { get; init; }
    public int? Pid { get; init; }
    public string Version { get; init; } = string.Empty;
    public DataFileStatus FileStatus { get; init; } = DataFileStatus.Missing;
}

public sealed class GuardStateRecord
{
    public string Version { get; init; } = string.Empty;
    public bool? Blocked { get; init; }
    public bool Manual { get; init; }
    public DateTimeOffset? Since { get; init; }
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();
    public int OkStreak { get; init; }
    public int FailStreak { get; init; }
    public int RecoveryGoal { get; init; }
    public DateTimeOffset? LastCheck { get; init; }
    public DateTimeOffset? LastAttempt { get; init; }
    public DateTimeOffset? LastComplete { get; init; }
    public DateTimeOffset? LastVerified { get; init; }
    public bool LastVerdictOk { get; init; }
    public bool CriticalOk { get; init; }
    public bool PendingClear { get; init; }
    public string Verdict { get; init; } = "unknown";
    public string Route { get; init; } = "unknown";
    public string Enforcement { get; init; } = string.Empty;
    public string EnforcementError { get; init; } = string.Empty;
    public IReadOnlyList<string> LastProblems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
    public IReadOnlyList<ProbeSample> Probes { get; init; } = Array.Empty<ProbeSample>();
    public DnsSample? Dns { get; init; }
    public WebRtcSample? WebRtc { get; init; }
    public FirewallAuditRecord? EmbeddedFirewall { get; init; }
    public DataFileStatus FileStatus { get; init; } = DataFileStatus.Missing;
}

public sealed class RoundProbeMetric
{
    public string Name { get; init; } = string.Empty;
    public bool Ok { get; init; }
    public bool Fallback { get; init; }
    public int Attempts { get; init; }
    public int ElapsedMs { get; init; }
    public int? CurlExit { get; init; }
}

public sealed class RoundRecord
{
    public int SchemaVersion { get; init; }
    public DateTimeOffset Timestamp { get; init; }
    public string Verdict { get; init; } = "unknown";
    public string Route { get; init; } = "unknown";
    public bool Blocked { get; init; }
    public string Action { get; init; } = "hold";
    public string Dns { get; init; } = "unknown";
    public string Stun { get; init; } = "unknown";
    public IReadOnlyList<string> Codes { get; init; } = Array.Empty<string>();
    public IReadOnlyList<RoundProbeMetric> Probes { get; init; } = Array.Empty<RoundProbeMetric>();
}

public sealed class LogIncidentEvent
{
    public DateTimeOffset Timestamp { get; init; }
    public bool IsBlock { get; init; }
    public string Kind { get; init; } = string.Empty; // auto, manual, stale, reconcile
    public string ReasonCode { get; init; } = string.Empty;
    public string ReasonLabel { get; init; } = string.Empty;
}

public sealed class CircuitBreakerIncident
{
    public DateTimeOffset? BlockedAt { get; init; }
    public DateTimeOffset? UnblockedAt { get; init; }
    public string Kind { get; init; } = string.Empty; // auto, manual, stale, reconcile, pre-window
    public string ReasonCode { get; init; } = string.Empty;
    public string ReasonLabel { get; init; } = string.Empty;
    public string UnblockKind { get; init; } = string.Empty;
    public bool IsActive { get; init; }
    public TimeSpan? Duration => (BlockedAt.HasValue && UnblockedAt.HasValue && UnblockedAt >= BlockedAt)
        ? UnblockedAt.Value - BlockedAt.Value
        : null;
}

public sealed class CheckLogEntry
{
    public DateTimeOffset Timestamp { get; init; }
    public string Verdict { get; init; } = "unknown";
    public string Route { get; init; } = "unknown";
    public int OkProbes { get; init; }
    public int TotalProbes { get; init; }
    public bool IsAllDown { get; init; }
    public bool IsClaudeOnly { get; init; }
    public bool IsDnsUnknown { get; init; }
    public IReadOnlyList<string> Codes { get; init; } = Array.Empty<string>();
}

public sealed class ProbeWindowStats
{
    public string Id { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public int TotalRounds { get; init; }
    public int PrimaryOk { get; init; }
    public int BackupOk { get; init; }
    public int FailedRounds => Math.Max(0, TotalRounds - PrimaryOk - BackupOk);
    public int MultiAttemptRounds { get; init; }
    public int ConnectErrors { get; init; }
    public int TimeoutErrors { get; init; }
    public int TlsErrors { get; init; }
    public int OtherErrors { get; init; }
    public int? MedianMs { get; init; }
    public int? P95Ms { get; init; }
    public double PrimarySuccessRate => TotalRounds > 0 ? (double)PrimaryOk / TotalRounds * 100.0 : 0.0;
    public double TotalSuccessRate => TotalRounds > 0 ? (double)(PrimaryOk + BackupOk) / TotalRounds * 100.0 : 0.0;
}

public sealed class LatencyPoint
{
    public DateTimeOffset Timestamp { get; init; }
    public string Verdict { get; init; } = "unknown";
    public int? ClaudeMs { get; init; }
    public int? OpenAiMs { get; init; }
    public int? CloudflareMs { get; init; }
    public int? CnMs { get; init; }
    public bool ClaudeOk { get; init; }
    public bool OpenAiOk { get; init; }
    public bool CloudflareOk { get; init; }
    public bool CnOk { get; init; }
}

public sealed class WindowAnalytics
{
    public TimeSpan Window { get; init; }
    public string WindowLabel { get; init; } = string.Empty;
    public DateTimeOffset From { get; init; }
    public DateTimeOffset To { get; init; }
    public bool HasLogEvents { get; init; }
    public bool HasRoundRecords { get; init; }
    public bool PartialLogData { get; init; }
    public bool PartialRoundData { get; init; }
    public DateTimeOffset? FirstRoundTimestamp { get; init; }
    public DateTimeOffset? LastRoundTimestamp { get; init; }
    public int RoundCount { get; init; }
    public int PassRounds { get; init; }
    public int FailRounds { get; init; }
    public int UnknownRounds { get; init; }
    public int Blocks { get; init; }
    public int AutomaticBlocks { get; init; }
    public int ManualBlocks { get; init; }
    public int Clears { get; init; }
    public int AllDownChecks { get; init; }
    public int ClaudeOnlyChecks { get; init; }
    public int UnknownChecks { get; init; }
    public int DnsUnknownChecks { get; init; }
    public int NetworkChanges { get; init; }
    public DateTimeOffset? LastBlockAt { get; init; }
    public DateTimeOffset? LastClearAt { get; init; }
    public IReadOnlyList<LogIncidentEvent> TimelineEvents { get; init; } = Array.Empty<LogIncidentEvent>();
    public IReadOnlyList<CircuitBreakerIncident> Incidents { get; init; } = Array.Empty<CircuitBreakerIncident>();
    public IReadOnlyList<CheckLogEntry> FailedOrUnknownChecks { get; init; } = Array.Empty<CheckLogEntry>();
    public IReadOnlyList<ProbeWindowStats> ProbeStats { get; init; } = Array.Empty<ProbeWindowStats>();
    public IReadOnlyList<LatencyPoint> LatencySeries { get; init; } = Array.Empty<LatencyPoint>();
    public double PassRate => RoundCount > 0 ? (double)PassRounds / RoundCount * 100.0 : 0.0;
}

public sealed class GuardSnapshot
{
    public DateTimeOffset LoadedAt { get; init; }
    public DataSourceMode SourceMode { get; init; }
    public string SourceDirectory { get; init; } = string.Empty;
    public string SourceDisplayLabel { get; init; } = string.Empty;
    public bool IsLive => SourceMode == DataSourceMode.ProductionService;
    public bool ServiceOnline => IsLive && HeartbeatHealth == HeartbeatHealth.Healthy
        && Heartbeat.Mode == "production-service" && State.FileStatus == DataFileStatus.Ok
        && State.Blocked.HasValue && State.Version.StartsWith("3.0", StringComparison.Ordinal);
    public bool IsV3CandidateBackend { get; init; }
    public string BackendOriginLabel { get; init; } = "离线记录";
    public GuardStateRecord State { get; init; } = new();
    public HeartbeatRecord Heartbeat { get; init; } = new();
    public FirewallAuditRecord Firewall { get; init; } = new();
    public DataFileStatus RoundsFileStatus { get; init; } = DataFileStatus.Missing;
    public DataFileStatus LogFileStatus { get; init; } = DataFileStatus.Missing;
    public bool PartialRounds { get; init; }
    public bool PartialLogs { get; init; }
    public IReadOnlyList<RoundRecord> Rounds { get; init; } = Array.Empty<RoundRecord>();
    public WindowAnalytics Stats24h { get; init; } = new();
    public WindowAnalytics Stats7d { get; init; } = new();
    public HeartbeatHealth HeartbeatHealth { get; init; } = HeartbeatHealth.Missing;
    public double? HeartbeatAgeSeconds { get; init; }
    public double? StateAgeSeconds { get; init; }
    public bool IsStateStale { get; init; }
    public bool IsFirewallStale { get; init; }
    public GuardHealthLevel HealthLevel { get; init; } = GuardHealthLevel.NoData;
    public string Headline { get; init; } = string.Empty;
    public string Subheadline { get; init; } = string.Empty;
    public IReadOnlyList<string> DiagnosticNotices { get; init; } = Array.Empty<string>();
}

public sealed class PortableSettings
{
    public string Theme { get; set; } = "Dark"; // Dark | Light
    public int RefreshIntervalSeconds { get; set; } = 5;
    public bool MinimizeToTray { get; set; } = true;
    public bool NotifyOnStatusChange { get; set; } = true;
    public bool MaskIpByDefault { get; set; } = true;
}

public static class GuardCanonicalLabels
{
    public static readonly IReadOnlyList<(string Id, string Label)> OrderedProbes = new[]
    {
        ("cloudflare", "Cloudflare"),
        ("claude", "Claude"),
        ("openai", "OpenAI"),
        ("cn", "国内参考")
    };

    public static readonly IReadOnlyDictionary<string, string> ProbeLabels = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["cloudflare"] = "Cloudflare",
        ["claude"] = "Claude",
        ["openai"] = "OpenAI",
        ["cn"] = "国内参考"
    };

    public static readonly IReadOnlyDictionary<string, string> ReasonLabels = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["TUNNEL_DOWN"] = "探针全部失败",
        ["CLAUDE_UNREACHABLE"] = "Claude 连续缺测",
        ["CLAUDE_RETRY"] = "Claude 首次缺测复检",
        ["IP_MISMATCH"] = "出口不一致",
        ["GEO"] = "出口地区异常",
        ["IPV6_EXIT"] = "IPv6 出口",
        ["GEO_CONFLICT"] = "地区信息矛盾",
        ["GEO_UNKNOWN"] = "地区未核实",
        ["WEBRTC_LEAK"] = "STUN 出口异常",
        ["DNS_LEAK"] = "DNS 异常",
        ["DNS_UNKNOWN"] = "DNS 未确认",
        ["STUN_LEAK"] = "STUN 出口异常",
        ["STUN_UNKNOWN"] = "STUN 未确认",
        ["MANUAL"] = "手动操作",
        ["STALE"] = "关键验证过期",
        ["ORPHAN_HOSTS"] = "检测到遗留封禁",
        ["PROBE_TIMEOUT"] = "探测整轮超时",
        ["PROBE_FAIL"] = "探针请求失败",
        ["COVERAGE"] = "主探针覆盖不足",
        ["FALLBACK"] = "回退备用探针",
        ["INCOMPLETE"] = "检测项缺失或过期",
        ["PROXY_UNKNOWN"] = "系统代理未识别",
        ["NETWORK_CHANGED"] = "网络切换或唤醒",
        ["STATE_UNKNOWN"] = "状态文件异常",
        ["CHECK_ERROR"] = "检测执行异常",
        ["PARTIAL_CHECK"] = "辅助检查未完成",
        ["ACTION_ERROR"] = "熔断执行异常"
    };

    public static readonly IReadOnlyDictionary<string, string> CountryNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["US"] = "美国", ["DE"] = "德国", ["SG"] = "新加坡", ["JP"] = "日本", ["GB"] = "英国",
        ["NL"] = "荷兰", ["FR"] = "法国", ["CA"] = "加拿大", ["AU"] = "澳大利亚", ["KR"] = "韩国",
        ["TW"] = "台湾", ["CH"] = "瑞士", ["SE"] = "瑞典", ["FI"] = "芬兰", ["IE"] = "爱尔兰",
        ["HK"] = "香港", ["CN"] = "中国内地", ["RU"] = "俄罗斯", ["IN"] = "印度", ["BR"] = "巴西",
        ["IT"] = "意大利", ["ES"] = "西班牙", ["PL"] = "波兰", ["NO"] = "挪威", ["MY"] = "马来西亚"
    };

    public static string GetReasonLabel(string code) =>
        ReasonLabels.TryGetValue(code, out var label) ? label : "触发保护";

    public static string GetCountryDisplay(string? loc)
    {
        if (string.IsNullOrWhiteSpace(loc)) return "—";
        var code = loc.Trim().ToUpperInvariant();
        return CountryNames.TryGetValue(code, out var cn) ? $"{cn} {code}" : code;
    }

    public static string GetRouteLabel(string? route) => route switch
    {
        "proxy" => "HTTP · 系统代理",
        "system" => "系统路由（含 TUN）",
        _ => "路径未知"
    };

    public static string GetRouteShortLabel(string? route) => route switch
    {
        "proxy" => "代理",
        "system" => "系统路由",
        _ => "路径未知"
    };

    public static string GetVerdictLabel(string? verdict) => verdict switch
    {
        "pass" => "通过",
        "fail" => "未通过",
        _ => "待确认"
    };

    public static string GetCurlExitLabel(int? curlExit) => curlExit switch
    {
        null => string.Empty,
        0 => "正常",
        6 => "DNS 解析失败 (6)",
        7 => "连接失败 (7)",
        28 => "请求超时 (28)",
        35 => "TLS 握手失败 (35)",
        52 => "空响应 (52)",
        56 => "网络接收失败 (56)",
        _ => $"传输错误 ({curlExit.Value})"
    };

    public static string ExtractCodePrefix(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var idx = raw.IndexOf(':');
        var token = (idx >= 0 ? raw[..idx] : raw).Trim();
        return ReasonLabels.ContainsKey(token) ? token : string.Empty;
    }
}
