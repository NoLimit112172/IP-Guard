using System.Globalization;
using System.Text;
using System.Text.Json;
using IPGuard.Core.IO;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using IPGuard.Engine;

namespace IPGuard.Service.Persistence;

/// <summary>
/// Atomic, rotation-safe, privacy-sanitized state/heartbeat/firewall/rounds/log persistence for IP-Guard 3.0.
/// - Fully compatible with IPGuard.Core.GuardStateLoader & Preview UI.
/// - Isolated in its own 3.0 state directory (never writes into 2.x state).
/// - Logs & rounds NEVER write accounts, IPs, proxy URIs, subscriptions, or raw exception messages.
/// </summary>
public sealed class GuardStateStore
{
    public const string StateSchemaVersion = "3.0";
    public const string ServiceVersion = "3.0.0";
    public const long MaxRoundsFileBytes = 2 * 1024 * 1024;
    public const long MaxLogFileBytes = 4 * 1024 * 1024;

    private static readonly HashSet<string> AllowedRoundCodes = new(StringComparer.Ordinal)
    {
        "CHECK_ERROR","PROBE_TIMEOUT","PROXY_UNKNOWN","PROBE_FAIL","PARTIAL_CHECK","COVERAGE",
        "FALLBACK","INCOMPLETE","TUNNEL_DOWN","CLAUDE_RETRY","CLAUDE_UNREACHABLE",
        "IP_MISMATCH","IPV6_EXIT","GEO","GEO_CONFLICT","GEO_UNKNOWN","DNS_LEAK",
        "DNS_UNKNOWN","WEBRTC_LEAK","STUN_UNKNOWN","NETWORK_CHANGED","STATE_UNKNOWN",
        "ACTION_ERROR","ORPHAN_HOSTS","STALE","MANUAL"
    };

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly string _stateDir;
    private readonly object _ioLock = new();

    private readonly bool _webRtcEnabled;

    public GuardStateStore(string stateDirectory, bool webRtcEnabled = true)
    {
        if (string.IsNullOrWhiteSpace(stateDirectory))
            throw new ArgumentException("State directory cannot be empty.", nameof(stateDirectory));
        _stateDir = Path.GetFullPath(stateDirectory);
        _webRtcEnabled = webRtcEnabled;
    }

    public string StateDirectory => _stateDir;
    public string StateFilePath => Path.Combine(_stateDir, "state.json");
    public string HeartbeatFilePath => Path.Combine(_stateDir, "heartbeat.json");
    public string FirewallFilePath => Path.Combine(_stateDir, "firewall.json");
    public string RoundsFilePath => Path.Combine(_stateDir, "rounds.jsonl");
    public string RoundsArchivePath => Path.Combine(_stateDir, "rounds.1.jsonl");
    public string LogFilePath => Path.Combine(_stateDir, "guard.log");
    public string LogArchivePath => Path.Combine(_stateDir, "guard.log.1");

    public void EnsureDirectory()
    {
        Directory.CreateDirectory(_stateDir);
        if (SafeFileReader.HasReparsePointInPath(_stateDir))
            throw new InvalidOperationException("状态目录包含重解析点，拒绝写入");
    }

    public EngineState LoadPersistedStateForStartup()
    {
        var loaded = GuardStateLoader.ReadStateFile(_stateDir);
        var s = new EngineState
        {
            ActionId = Guid.NewGuid().ToString("N")
        };

        if (loaded.FileStatus == DataFileStatus.Ok && loaded.Blocked.HasValue)
        {
            s.Blocked = loaded.Blocked.Value;
            s.Manual = loaded.Manual;
            s.Since = loaded.Since;
            s.Reasons = loaded.Reasons.ToList();
            s.LastVerified = loaded.LastVerified;
            s.LastComplete = loaded.LastComplete;
            s.LastCheck = loaded.LastCheck;
            s.Route = loaded.Route;
            s.Enforcement = loaded.Blocked.Value
                ? (string.IsNullOrEmpty(loaded.Enforcement) ? "pending" : loaded.Enforcement)
                : (string.IsNullOrEmpty(loaded.Enforcement) ? "clear" : loaded.Enforcement);
            s.EnforcementError = loaded.EnforcementError;
            s.PendingClear = loaded.PendingClear;
            s.RecoveryGoal = loaded.RecoveryGoal;
        }
        else if (loaded.FileStatus != DataFileStatus.Missing)
        {
            // Crash-corrupt state.json -> preserve safe unknown/error indicator, never claim healthy.
            s.Verdict = "unknown";
            s.Warnings.Add("STATE_UNKNOWN: 启动时历史状态损坏，等待新检测与对账");
            s.Enforcement = "error";
            s.EnforcementError = "STATE_CORRUPT";
        }

        // Always reset volatile streaks on fresh startup (matching 2.3.1 guard.ps1 startup behavior)
        s.OkStreak = 0;
        s.FailStreak = 0;
        s.Verdict = "unknown";
        s.LastVerdictOk = false;
        return s;
    }

    public void SaveState(EngineState s, FirewallAuditOutcome? latestFirewall)
    {
        EnsureDirectory();
        // Distinguish an intentionally disabled check from missing or stale evidence.
        var stun = _webRtcEnabled ? s.WebRtc :
            new EngineWebRtcInput { Enabled = false, Status = "disabled", Note = "disabled" };
        var dto = new
        {
            version = StateSchemaVersion,
            blocked = s.Blocked,
            manual = s.Manual,
            since = s.Since?.ToString("o") ?? string.Empty,
            reasons = s.Reasons,
            okStreak = s.OkStreak,
            failStreak = s.FailStreak,
            recoveryGoal = s.RecoveryGoal,
            actionId = s.ActionId,
            lastCheck = s.LastCheck?.ToString("o") ?? string.Empty,
            lastAttempt = s.LastCheck?.ToString("o") ?? string.Empty,
            lastComplete = s.LastComplete?.ToString("o") ?? string.Empty,
            lastVerified = s.LastVerified?.ToString("o") ?? string.Empty,
            lastVerdictOk = s.LastVerdictOk,
            criticalOk = s.CriticalOk,
            pendingClear = s.PendingClear,
            verdict = NormalizeToken(s.Verdict, new[] { "pass", "fail", "unknown" }, "unknown"),
            route = NormalizeToken(s.Route, new[] { "proxy", "system", "unknown" }, "unknown"),
            enforcement = s.Enforcement,
            enforcementError = SanitizeShortCode(s.EnforcementError),
            lastProblems = s.LastProblems,
            warnings = s.Warnings,
            probes = s.Probes.Select(p => new
            {
                name = p.Name,
                ip = p.Ip,
                loc = p.Loc,
                ok = p.Ok,
                path = s.Route,
                fallback = p.Fallback,
                recovery = false,
                attempts = p.Attempts,
                elapsedMs = p.ElapsedMs,
                curlExit = p.CurlExit
            }).ToArray(),
            dns = s.Dns is null ? null : new
            {
                ts = s.Dns.Timestamp.ToString("o"),
                enabled = s.Dns.Enabled,
                status = s.Dns.Status,
                servers = s.Dns.HasServers ? new[] { "verified" } : Array.Empty<string>(),
                bad = s.Dns.HasBad ? new[] { "forbidden-resolver" } : Array.Empty<string>(),
                geoMissing = 0,
                note = s.Dns.Status
            },
            webrtc = stun is null ? null : new
            {
                ts = stun.Enabled ? stun.Timestamp.ToString("o") : string.Empty,
                enabled = stun.Enabled,
                status = stun.Status,
                ip = stun.Ip,
                note = stun.Note,
                mismatchCount = 0,
                rejectVerified = stun.RejectVerified,
                firewallVerified = stun.FirewallVerified
            },
            firewall = latestFirewall is null ? null : new
            {
                status = latestFirewall.Status,
                version = latestFirewall.Version,
                note = latestFirewall.Note,
                ipv4 = latestFirewall.Ipv4,
                ipv6 = latestFirewall.Ipv6,
                udp = latestFirewall.Udp,
                ts = latestFirewall.Timestamp.ToString("o")
            }
        };

        lock (_ioLock)
            WriteAtomicJson(StateFilePath, dto);
    }

    public void SaveHeartbeat(DateTimeOffset now, DateTimeOffset startedAt, int pid, string runtimeMode = "service-candidate")
    {
        EnsureDirectory();
        var dto = new
        {
            ts = now.ToString("o"),
            startedAt = startedAt.ToString("o"),
            pid,
            version = ServiceVersion,
            mode = runtimeMode
        };
        lock (_ioLock)
            WriteAtomicJson(HeartbeatFilePath, dto);
    }

    public void SaveFirewallAudit(FirewallAuditOutcome fw)
    {
        EnsureDirectory();
        var dto = new
        {
            status = fw.Status,
            version = fw.Version,
            note = fw.Note,
            ipv4 = fw.Ipv4,
            ipv6 = fw.Ipv6,
            udp = fw.Udp,
            ts = fw.Timestamp.ToString("o")
        };
        lock (_ioLock)
            WriteAtomicJson(FirewallFilePath, dto);
    }

    /// <summary>
    /// Appends a strictly allowlisted telemetry record to rounds.jsonl with 2 MiB single-archive rotation and partial-line recovery.
    /// Zero IPs, URLs, proxies, or raw warning text ever enter rounds.jsonl.
    /// </summary>
    public void AppendRound(EngineState s, GuardDecision decision, DateTimeOffset now)
    {
        EnsureDirectory();
        RejectReparsePoint(RoundsFilePath);
        RejectReparsePoint(RoundsArchivePath);

        var codes = new List<string>();
        foreach (var msg in s.Warnings.Concat(s.LastProblems))
        {
            var token = msg.Split(':', 2)[0].Trim();
            if (AllowedRoundCodes.Contains(token) && !codes.Contains(token, StringComparer.Ordinal))
                codes.Add(token);
        }
        if (s.Enforcement == "error" && !codes.Contains("ACTION_ERROR", StringComparer.Ordinal))
            codes.Add("ACTION_ERROR");

        var probes = s.Probes.Select(p => new
        {
            name = NormalizeToken(p.Name, new[] { "claude", "openai", "cloudflare", "cn" }, "other"),
            ok = p.Ok,
            fallback = p.Fallback,
            attempts = Math.Clamp(p.Attempts, 0, 1000),
            elapsedMs = (int)Math.Clamp(p.ElapsedMs, 0, 86_400_000),
            curlExit = p.CurlExit is >= 0 and <= 255 ? p.CurlExit : null
        }).ToArray();

        var record = new
        {
            v = 1,
            ts = now.ToString("o"),
            verdict = NormalizeToken(s.Verdict, new[] { "pass", "fail", "unknown" }, "unknown"),
            route = NormalizeToken(s.Route, new[] { "system", "proxy", "unknown" }, "unknown"),
            blocked = s.Blocked,
            action = decision switch { GuardDecision.Block => "block", GuardDecision.Clear => "clear", _ => "hold" },
            codes,
            probes,
            dns = NormalizeToken(s.Dns?.Status ?? "unknown", new[] { "ok", "leak", "unknown" }, "unknown"),
            stun = !_webRtcEnabled ? "disabled" : NormalizeToken(s.WebRtc?.Status ?? "unknown", new[] { "protected", "blocked", "leak", "unknown" }, "unknown")
        };

        var line = JsonSerializer.Serialize(record, CompactJson) + "\n";
        var bytes = Encoding.UTF8.GetBytes(line);

        lock (_ioLock)
        {
            if (File.Exists(RoundsFilePath) && new FileInfo(RoundsFilePath).Length + bytes.Length + 1 > MaxRoundsFileBytes)
            {
                if (File.Exists(RoundsArchivePath))
                    File.Replace(RoundsFilePath, RoundsArchivePath, null);
                else
                    File.Move(RoundsFilePath, RoundsArchivePath);
            }

            using var fs = new FileStream(RoundsFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 0)
            {
                fs.Position = fs.Length - 1;
                if (fs.ReadByte() != '\n')
                    fs.WriteByte((byte)'\n');
            }
            fs.Position = fs.Length;
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
    }

    /// <summary>
    /// Writes a strictly sanitized controller log entry (compatible with GuardAnalyticsEngine / 2.3.1).
    /// NEVER emits IPs, URLs, proxies, accounts, or arbitrary strings.
    /// </summary>
    public void WriteControllerLog(DateTimeOffset now, string level, string safeMessage)
    {
        EnsureDirectory();
        var lvl = level is "INFO" or "WARN" or "ERROR" ? level : "INFO";
        var clean = safeMessage.Replace('\r', ' ').Replace('\n', ' ').Trim();
        // Belt-and-suspenders: strip any accidental IPv4 or URL before writing to log!
        if (RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(clean))
            clean = "REDACTED_CONTROLLER_EVENT";

        var line = $"{now.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} [{lvl}] {clean}{Environment.NewLine}";

        lock (_ioLock)
        {
            RejectReparsePoint(LogFilePath);
            RejectReparsePoint(LogArchivePath);

            if (File.Exists(LogFilePath) && new FileInfo(LogFilePath).Length > MaxLogFileBytes)
            {
                if (File.Exists(LogArchivePath))
                    File.Replace(LogFilePath, LogArchivePath, null);
                else
                    File.Move(LogFilePath, LogArchivePath);
            }

            using var fs = new FileStream(LogFilePath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            fs.Position = fs.Length;
            var bytes = Encoding.UTF8.GetBytes(line);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
    }

    private static void WriteAtomicJson(string path, object dto)
    {
        RejectReparsePoint(path);
        var json = JsonSerializer.Serialize(dto, CompactJson);
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                var bytes = Encoding.UTF8.GetBytes(json);
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    if (File.Exists(path))
                        File.Replace(tmp, path, null);
                    else
                        File.Move(tmp, path);
                    return;
                }
                catch (IOException) when (attempt < 4)
                {
                    Thread.Sleep(25);
                }
            }
        }
        finally
        {
            if (File.Exists(tmp))
                try { File.Delete(tmp); } catch { }
        }
    }

    private static void RejectReparsePoint(string path)
    {
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException($"拒绝写入重解析点文件：{Path.GetFileName(path)}");
    }

    private static string NormalizeToken(string val, string[] allowed, string fallback) =>
        allowed.Contains(val, StringComparer.Ordinal) ? val : fallback;

    private static string SanitizeShortCode(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        if (RedactedDiagnosticsBuilder.ContainsForbiddenSensitivePattern(raw)) return "ENFORCEMENT_ERROR";
        return raw.Length > 120 ? raw[..120] : raw;
    }
}
