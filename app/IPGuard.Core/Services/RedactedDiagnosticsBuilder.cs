using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using IPGuard.Core.Models;

namespace IPGuard.Core.Services;

/// <summary>
/// Strict allowlist-only redacted diagnostic builder.
/// Only trusted Chinese labels, canonical tokens, formatted timestamps and bounded counters
/// may enter the output. Never emits IPs, URLs, paths, raw warnings, raw log lines, or exceptions.
/// </summary>
public static partial class RedactedDiagnosticsBuilder
{
    public static string BuildReport(GuardSnapshot snapshot, bool detailed = true, bool include7d = false)
    {
        var sb = new StringBuilder(1024);
        var inv = CultureInfo.InvariantCulture;
        var nowStr = snapshot.LoadedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", inv);

        sb.AppendLine($"IP-Guard 3.0 脱敏诊断  ·  {nowStr}");
        sb.AppendLine(snapshot.IsLive ? "运行模式：3.0 Windows 服务" : "运行模式：离线记录");

        // Latest state line (strictly allowlisted)
        var latestState = BuildAllowlistedStateLine(snapshot.State);
        var beatLabel = snapshot.HeartbeatHealth switch
        {
            HeartbeatHealth.Healthy => "心跳正常",
            HeartbeatHealth.Stale => "心跳过期",
            HeartbeatHealth.Unreadable => "心跳无法读取",
            _ => "心跳未确认"
        };
        sb.AppendLine($"{latestState}  ·  {beatLabel}");

        // Firewall summary (strictly allowlisted booleans and enum)
        var fwStatus = snapshot.Firewall.Status switch
        {
            "ok" => "已匹配",
            "missing" => "存在缺失",
            _ => "待核实"
        };
        var fwCoverage = snapshot.Firewall.FileStatus == DataFileStatus.Ok
            ? $"IPv4={(snapshot.Firewall.Ipv4 ? "是" : "否")} / IPv6={(snapshot.Firewall.Ipv6 ? "是" : "否")} / UDP={(snapshot.Firewall.Udp ? "是" : "否")}"
            : "无有效核验记录";
        sb.AppendLine($"防火墙核验：{fwStatus}（{fwCoverage}）");

        // DNS & STUN summary (strictly allowlisted)
        var dnsStatus = snapshot.State.Dns?.Status switch
        {
            "ok" => "通过",
            "leak" => "异常",
            _ => "未确认"
        };
        var dnsCount = snapshot.State.Dns is not null ? Math.Clamp(snapshot.State.Dns.ServerCount, 0, 999) : 0;
        var stunStatus = snapshot.State.WebRtc?.Status switch
        {
            "disabled" => "未启用",
            "protected" => "已保护",
            "blocked" => snapshot.State.WebRtc.RejectVerified && snapshot.State.WebRtc.FirewallVerified ? "已阻断（已核验）" : "已阻断（未核验）",
            "leak" => "异常",
            _ => "未确认"
        };
        sb.AppendLine($"辅助核验：DNS {dnsStatus}{(snapshot.IsLive ? "" : $"（解析器数 {dnsCount}）")}  ·  STUN/UDP {stunStatus}");

        // 24h summary
        AppendWindowSection(sb, snapshot.Stats24h, detailed);

        if (include7d)
        {
            sb.AppendLine();
            AppendWindowSection(sb, snapshot.Stats7d, detailed: false);
        }

        return sb.ToString().TrimEnd();
    }

    private static string BuildAllowlistedStateLine(GuardStateRecord s)
    {
        if (s.FileStatus == DataFileStatus.Missing)
            return "暂无有效状态";
        if (s.FileStatus != DataFileStatus.Ok)
            return "上次状态无法读取";

        var v = GuardCanonicalLabels.GetVerdictLabel(s.Verdict);
        var flag = string.Equals(s.Enforcement, "error", StringComparison.OrdinalIgnoreCase)
            ? "执行异常"
            : s.Blocked == true ? "已熔断"
            : s.Blocked == false ? "未熔断"
            : "熔断状态未知";
        var path = GuardCanonicalLabels.GetRouteShortLabel(s.Route);
        var completed = s.LastComplete.HasValue
            ? s.LastComplete.Value.ToLocalTime().ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
            : "时间未知";
        return $"上次记录 {completed}  ·  {v}  ·  {flag}  ·  {path}";
    }

    private static void AppendWindowSection(StringBuilder sb, WindowAnalytics stats, bool detailed)
    {
        var inv = CultureInfo.InvariantCulture;
        var header = !stats.HasLogEvents
            ? $"{stats.WindowLabel}  ·  暂无事件记录"
            : $"{stats.WindowLabel}  ·  熔断 {stats.Blocks} 次  ·  全部失败 {stats.AllDownChecks} 轮  ·  Claude 单项失败 {stats.ClaudeOnlyChecks} 轮";
        if (stats.PartialLogData)
            header += "（记录不完整）";
        sb.AppendLine(header);

        if (stats.HasLogEvents)
        {
            sb.AppendLine($"自动熔断 {stats.AutomaticBlocks} 次，手动熔断 {stats.ManualBlocks} 次，解除 {stats.Clears} 次");
            sb.AppendLine($"待确认 {stats.UnknownChecks} 轮，其中 DNS 未确认 {stats.DnsUnknownChecks} 轮。网络变化或唤醒 {stats.NetworkChanges} 次。");
            sb.AppendLine("按守护日志统计。连续失败可以属于同一次熔断，探针全部失败不代表整机断网。");

            var tailEvents = stats.TimelineEvents.TakeLast(6);
            foreach (var ev in tailEvents)
            {
                var ts = ev.Timestamp.ToLocalTime().ToString("MM-dd HH:mm:ss", inv);
                if (ev.IsBlock)
                    sb.AppendLine($"{ts}  熔断 · {ev.ReasonLabel}");
                else
                    sb.AppendLine($"{ts}  解除熔断");
            }
        }

        if (!detailed)
            return;

        if (stats.HasRoundRecords && stats.FirstRoundTimestamp.HasValue && stats.LastRoundTimestamp.HasValue)
        {
            var f = stats.FirstRoundTimestamp.Value.ToLocalTime().ToString("MM-dd HH:mm", inv);
            var l = stats.LastRoundTimestamp.Value.ToLocalTime().ToString("MM-dd HH:mm", inv);
            sb.AppendLine($"逐轮记录 {stats.RoundCount} 轮（{f} 至 {l}）");

            foreach (var p in stats.ProbeStats)
            {
                if (p.TotalRounds <= 0) continue;
                var dur = (p.MedianMs.HasValue && p.P95Ms.HasValue)
                    ? $"中位 {p.MedianMs.Value} ms，P95 {p.P95Ms.Value} ms"
                    : "暂无耗时";
                sb.AppendLine($"{p.Label} 主探针成功 {p.PrimaryOk}/{p.TotalRounds}，备用成功 {p.BackupOk}，多次尝试 {p.MultiAttemptRounds}，{dur}");
                if (p.ConnectErrors + p.TimeoutErrors + p.TlsErrors > 0)
                {
                    sb.AppendLine($"  末次请求错误中，连接失败 {p.ConnectErrors}，超时 {p.TimeoutErrors}，TLS 握手失败 {p.TlsErrors}");
                }
            }
            sb.AppendLine("分母为该探针有结果的轮数。耗时仅统计主探针成功轮次，含重试等待。");
        }
        else
        {
            sb.AppendLine("暂无逐轮记录，等待后台完成检测。");
        }

        if (stats.PartialRoundData)
        {
            sb.AppendLine("部分逐轮记录无法解析，上述统计可能不完整。");
        }
    }

    [GeneratedRegex(@"\b\d{1,3}(?:\.\d{1,3}){3}\b", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Regex();

    // Real IPv6 addresses always contain at least two colons (e.g. ::1, 2001:db8::7, fe80::1).
    [GeneratedRegex(@"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6Regex();

    [GeneratedRegex(@"\b\d{2}:\d{2}(?::\d{2})?\b", RegexOptions.CultureInvariant)]
    private static partial Regex TimeStampRegex();

    [GeneratedRegex(@"https?://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"[A-Za-z]:\\", RegexOptions.CultureInvariant)]
    private static partial Regex WindowsPathRegex();

    /// <summary>
    /// Verification helper used by unit tests to ensure no IP, URL, or file path leaks into the redacted report.
    /// Properly ignores formatted HH:mm and HH:mm:ss timestamps while still catching IPv4 and IPv6 addresses.
    /// </summary>
    public static bool ContainsForbiddenSensitivePattern(string report)
    {
        if (Ipv4Regex().IsMatch(report)) return true;
        var withoutTimestamps = TimeStampRegex().Replace(report, string.Empty);
        foreach (Match m in Ipv6Regex().Matches(withoutTimestamps))
        {
            // Ignore bare "::" without hex/address context only if length < 3; catch "::1", "2001:db8::7", etc.
            if (m.Value.Length >= 3 && m.Value.Any(char.IsLetterOrDigit))
                return true;
        }
        if (UrlRegex().IsMatch(report)) return true;
        if (WindowsPathRegex().IsMatch(report)) return true;
        return false;
    }
}
