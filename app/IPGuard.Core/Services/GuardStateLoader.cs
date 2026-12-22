using System.Globalization;
using System.Text.Json;
using IPGuard.Core.IO;
using IPGuard.Core.Models;

namespace IPGuard.Core.Services;

public static class GuardStateLoader
{
    public const int HeartbeatMaxAgeSeconds = 15;
    public const int HeartbeatFutureSkewSeconds = -5;
    public const int StateStaleSeconds = 180;
    public const int FirewallStaleSeconds = 330;

    public static GuardSnapshot CreatePendingRealSnapshot(
        string stateDirectory,
        DataSourceMode mode,
        string displayLabel,
        DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.Now;
        var empty24 = GuardAnalyticsEngine.AnalyzeWindow(Array.Empty<string>(), false, Array.Empty<RoundRecord>(), false, now, TimeSpan.FromHours(24), "近 24 小时");
        var empty7d = GuardAnalyticsEngine.AnalyzeWindow(Array.Empty<string>(), false, Array.Empty<RoundRecord>(), false, now, TimeSpan.FromDays(7), "近 7 天");
        return new GuardSnapshot
        {
            LoadedAt = now,
            SourceMode = mode,
            SourceDirectory = stateDirectory,
            SourceDisplayLabel = displayLabel,
            State = new GuardStateRecord { FileStatus = DataFileStatus.Missing },
            Heartbeat = new HeartbeatRecord { FileStatus = DataFileStatus.Missing },
            Firewall = new FirewallAuditRecord { FileStatus = DataFileStatus.Missing, Status = "unknown" },
            RoundsFileStatus = DataFileStatus.Missing,
            LogFileStatus = DataFileStatus.Missing,
            Stats24h = empty24,
            Stats7d = empty7d,
            HeartbeatHealth = HeartbeatHealth.Missing,
            IsStateStale = true,
            IsFirewallStale = true,
            HealthLevel = GuardHealthLevel.NoData,
            Headline = "等待检测…",
            Subheadline = "正在核对服务心跳与最近一轮检测。",
            DiagnosticNotices = new[] { "正在读取状态，请稍候…" }
        };
    }

    public static Task<GuardSnapshot> LoadRealAsync(
        string stateDirectory,
        DataSourceMode mode,
        string displayLabel,
        string? preNotice = null,
        DateTimeOffset? nowOverride = null,
        CancellationToken ct = default)
    {
        return Task.Run(() => LoadReal(stateDirectory, mode, displayLabel, preNotice, nowOverride), ct);
    }

    public static GuardSnapshot LoadReal(
        string stateDirectory,
        DataSourceMode mode,
        string displayLabel,
        string? preNotice = null,
        DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.Now;
        var notices = new List<string>();
        if (!string.IsNullOrWhiteSpace(preNotice))
            notices.Add(preNotice);

        bool dirValid = SafeFileReader.IsSafeAbsoluteDirectoryPath(stateDirectory, out var normalizedDir);
        if (!dirValid)
        {
            if (notices.Count == 0)
                notices.Add("状态目录不可用或路径不安全，未加载任何数据。");

            var empty24 = GuardAnalyticsEngine.AnalyzeWindow(Array.Empty<string>(), false, Array.Empty<RoundRecord>(), false, now, TimeSpan.FromHours(24), "近 24 小时");
            var empty7d = GuardAnalyticsEngine.AnalyzeWindow(Array.Empty<string>(), false, Array.Empty<RoundRecord>(), false, now, TimeSpan.FromDays(7), "近 7 天");
            return new GuardSnapshot
            {
                LoadedAt = now,
                SourceMode = mode,
                SourceDirectory = stateDirectory,
                SourceDisplayLabel = displayLabel,
                State = new GuardStateRecord { FileStatus = DataFileStatus.Missing },
                Heartbeat = new HeartbeatRecord { FileStatus = DataFileStatus.Missing },
                Firewall = new FirewallAuditRecord { FileStatus = DataFileStatus.Missing },
                RoundsFileStatus = DataFileStatus.Missing,
                LogFileStatus = DataFileStatus.Missing,
                Stats24h = empty24,
                Stats7d = empty7d,
                HeartbeatHealth = HeartbeatHealth.Missing,
                IsStateStale = true,
                IsFirewallStale = true,
                HealthLevel = GuardHealthLevel.NoData,
                Headline = "数据源目录不可用",
                Subheadline = mode == DataSourceMode.ProductionService
                    ? "请确认 IP-Guard 3.0 服务已启动，且当前账户可读取服务状态。"
                    : "检查目录权限和状态文件。",
                DiagnosticNotices = notices
            };
        }

        var state = ReadStateFile(normalizedDir);
        var heartbeat = ReadHeartbeatFile(normalizedDir);
        if (mode == DataSourceMode.ProductionService)
        {
            if (heartbeat.FileStatus == DataFileStatus.Ok && (heartbeat.Mode != "production-service" ||
                !heartbeat.Version.StartsWith("3.0", StringComparison.Ordinal)))
                heartbeat = new HeartbeatRecord { FileStatus = DataFileStatus.Corrupt };
            if (state.FileStatus == DataFileStatus.Ok && (!state.Version.StartsWith("3.0", StringComparison.Ordinal) || !state.Blocked.HasValue))
                state = new GuardStateRecord { FileStatus = DataFileStatus.Corrupt };
        }
        var firewall = ReadFirewallFile(normalizedDir, state.EmbeddedFirewall);
        var (rounds, roundsStatus, partialRounds) = ReadRoundsFiles(normalizedDir);
        var (logLines, logStatus, partialLogs) = ReadLogFiles(normalizedDir);

        var stats24h = GuardAnalyticsEngine.AnalyzeWindow(logLines, partialLogs, rounds, partialRounds, now, TimeSpan.FromHours(24), "近 24 小时");
        var stats7d = GuardAnalyticsEngine.AnalyzeWindow(logLines, partialLogs, rounds, partialRounds, now, TimeSpan.FromDays(7), "近 7 天");

        return AssembleSnapshot(
            now, mode, normalizedDir, displayLabel,
            state, heartbeat, firewall,
            rounds, roundsStatus, partialRounds,
            logStatus, partialLogs,
            stats24h, stats7d, notices);
    }

    public static GuardSnapshot AssembleSnapshot(
        DateTimeOffset now,
        DataSourceMode mode,
        string sourceDirectory,
        string displayLabel,
        GuardStateRecord state,
        HeartbeatRecord heartbeat,
        FirewallAuditRecord firewall,
        IReadOnlyList<RoundRecord> rounds,
        DataFileStatus roundsStatus,
        bool partialRounds,
        DataFileStatus logStatus,
        bool partialLogs,
        WindowAnalytics stats24h,
        WindowAnalytics stats7d,
        List<string> notices)
    {
        HeartbeatHealth hbHealth;
        double? hbAge = null;
        if (heartbeat.FileStatus == DataFileStatus.Missing)
        {
            hbHealth = HeartbeatHealth.Missing;
        }
        else if (heartbeat.FileStatus != DataFileStatus.Ok || !heartbeat.Timestamp.HasValue)
        {
            hbHealth = HeartbeatHealth.Unreadable;
        }
        else
        {
            hbAge = (now - heartbeat.Timestamp.Value).TotalSeconds;
            hbHealth = (hbAge >= HeartbeatFutureSkewSeconds && hbAge <= HeartbeatMaxAgeSeconds)
                ? HeartbeatHealth.Healthy
                : HeartbeatHealth.Stale;
        }

        double? stateAge = null;
        bool isStateStale = true;
        var refTs = state.LastComplete ?? state.LastCheck;
        if (state.FileStatus == DataFileStatus.Ok && refTs.HasValue)
        {
            stateAge = (now - refTs.Value).TotalSeconds;
            isStateStale = stateAge < HeartbeatFutureSkewSeconds || stateAge > StateStaleSeconds;
        }

        bool isFirewallStale = true;
        if (firewall.Timestamp.HasValue)
        {
            var fwAge = (now - firewall.Timestamp.Value).TotalSeconds;
            isFirewallStale = fwAge < HeartbeatFutureSkewSeconds || fwAge > FirewallStaleSeconds;
        }

        if (state.FileStatus == DataFileStatus.Missing)
            notices.Add("未找到 state.json，无法确认当前出口与熔断状态。");
        else if (state.FileStatus != DataFileStatus.Ok)
            notices.Add("state.json 解析失败或超过大小限制。");
        else if (isStateStale)
            notices.Add("state.json 最近检测时间已超过 180 秒，状态已过期。");

        if (hbHealth == HeartbeatHealth.Missing)
            notices.Add("未找到 heartbeat.json，无法确认守护是否在运行。");
        else if (hbHealth == HeartbeatHealth.Unreadable)
            notices.Add("heartbeat.json 无法解析或与当前服务不匹配。");
        else if (hbHealth == HeartbeatHealth.Stale)
            notices.Add("守护心跳超过 15 秒未更新，服务可能已停止或休眠。");

        if (partialRounds)
            notices.Add("rounds.jsonl / rounds.1.jsonl 存在无法解析或截断的行，已跳过坏行并保留有效数据。");
        if (partialLogs)
            notices.Add("guard.log / guard.log.1 部分内容无法完整读取，统计覆盖可能不完整。");

        var (healthLevel, headline, subheadline) = ComputeHeadline(state, hbHealth, isStateStale);

        bool isV3Candidate = mode == DataSourceMode.RealManual &&
            (state.Version.StartsWith("3.0", StringComparison.OrdinalIgnoreCase) ||
             heartbeat.Version.StartsWith("3.0", StringComparison.OrdinalIgnoreCase));

        string backendOrigin = mode == DataSourceMode.ProductionService ? "IP-Guard 3.0 Windows 服务" : "离线记录";
        string effectiveDisplayLabel = isV3Candidate ? "3.0 离线记录" : displayLabel;

        return new GuardSnapshot
        {
            LoadedAt = now,
            SourceMode = mode,
            SourceDirectory = sourceDirectory,
            SourceDisplayLabel = effectiveDisplayLabel,
            IsV3CandidateBackend = isV3Candidate,
            BackendOriginLabel = backendOrigin,
            State = state,
            Heartbeat = heartbeat,
            Firewall = firewall,
            RoundsFileStatus = roundsStatus,
            LogFileStatus = logStatus,
            PartialRounds = partialRounds,
            PartialLogs = partialLogs,
            Rounds = rounds,
            Stats24h = stats24h,
            Stats7d = stats7d,
            HeartbeatHealth = hbHealth,
            HeartbeatAgeSeconds = hbAge,
            StateAgeSeconds = stateAge,
            IsStateStale = isStateStale,
            IsFirewallStale = isFirewallStale,
            HealthLevel = healthLevel,
            Headline = headline,
            Subheadline = subheadline,
            DiagnosticNotices = notices
        };
    }

    private static (GuardHealthLevel Level, string Headline, string Subheadline) ComputeHeadline(
        GuardStateRecord state,
        HeartbeatHealth hbHealth,
        bool isStateStale)
    {
        if (state.FileStatus == DataFileStatus.Missing)
        {
            return (GuardHealthLevel.NoData,
                "等待首次检测",
                "暂未读取到 state.json，请确认守护程序已启动。");
        }

        if (state.FileStatus != DataFileStatus.Ok)
        {
            return (GuardHealthLevel.Error,
                "状态文件无法读取",
                "state.json 损坏、格式不完整或路径受限，无法判定当前出口安全。");
        }

        if (string.Equals(state.Enforcement, "error", StringComparison.OrdinalIgnoreCase))
        {
            return (GuardHealthLevel.Error,
                "熔断执行异常",
                "上次 hosts 写入或进程清理未完成，请核查日志与状态。");
        }

        if (state.Blocked == true)
        {
            var reasonCode = state.Reasons.Select(GuardCanonicalLabels.ExtractCodePrefix).FirstOrDefault(c => c.Length > 0);
            var reasonLabel = string.IsNullOrEmpty(reasonCode) ? "已触发保护" : GuardCanonicalLabels.GetReasonLabel(reasonCode);
            var modeText = state.Manual ? "手动熔断锁定" : $"自动熔断 · {reasonLabel}";
            var sub = state.Manual
                ? "当前处于手动熔断状态，需要手动解除。"
                : (state.RecoveryGoal > 0
                    ? $"已阻断 Claude 访问（恢复进度：连续通过 {state.OkStreak}/{state.RecoveryGoal} 轮）。"
                    : "已触发熔断保护，等待出口与辅助核验连续通过。");
            return (GuardHealthLevel.Blocked, modeText, sub);
        }

        if (hbHealth != HeartbeatHealth.Healthy)
        {
            var hbText = hbHealth == HeartbeatHealth.Stale ? "守护心跳过期" : "守护心跳未确认";
            return (GuardHealthLevel.Warning,
                hbText,
                "守护进程可能已停止或休眠，以下仅为最近一次记录。");
        }

        if (isStateStale)
        {
            return (GuardHealthLevel.Warning,
                "状态已过期 · 待核实",
                "最近一次完成检测超过 180 秒，关键出口验证可能已失效。");
        }

        if (state.Verdict == "fail")
        {
            var code = state.LastProblems.Select(GuardCanonicalLabels.ExtractCodePrefix).FirstOrDefault(c => c.Length > 0);
            var label = string.IsNullOrEmpty(code) ? "检测未通过" : GuardCanonicalLabels.GetReasonLabel(code);
            return (GuardHealthLevel.Warning,
                $"本轮检测未通过 · {label}",
                "尚未触发熔断，请查看网络诊断与复检结果。");
        }

        if (state.Verdict == "pass" && state.Blocked == false)
        {
            int okCount = state.Probes.Count(p => p.Ok);
            int totalCount = state.Probes.Count;
            var loc = state.Probes.FirstOrDefault(p => p.Ok && !string.IsNullOrEmpty(p.Loc))?.Loc;
            var locText = string.IsNullOrEmpty(loc) ? string.Empty : $" · {GuardCanonicalLabels.GetCountryDisplay(loc)}";
            var sub = totalCount > 0
                ? $"{okCount}/{totalCount} 个探针出口 IP 一致{locText}"
                : $"最近一次检测通过{locText}";
            return (GuardHealthLevel.Healthy, "本轮检测通过", sub);
        }

        return (GuardHealthLevel.Warning,
            "数据不足 · 待确认",
            state.FailStreak > 0
                ? $"Claude 出口连续未确认（{state.FailStreak} 轮），等待独立复检确认。"
                : "部分探针、DNS 或 STUN 尚未完成核实，当前为待确认状态。");
    }

    public static GuardStateRecord ReadStateFile(string dir)
    {
        var read = SafeFileReader.ReadTextShared(dir, "state.json", SafeFileReader.MaxStateBytes);
        if (!read.IsOk)
            return new GuardStateRecord { FileStatus = read.Status };

        try
        {
            using var doc = JsonDocument.Parse(read.Content);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return new GuardStateRecord { FileStatus = DataFileStatus.Corrupt };

            bool? blocked = null;
            if (root.TryGetProperty("blocked", out var bProp))
            {
                if (bProp.ValueKind == JsonValueKind.True) blocked = true;
                else if (bProp.ValueKind == JsonValueKind.False) blocked = false;
                else return new GuardStateRecord { FileStatus = DataFileStatus.Corrupt };
            }

            var probes = new List<ProbeSample>();
            if (root.TryGetProperty("probes", out var probesEl))
            {
                foreach (var item in EnumerateObjectOrArray(probesEl))
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    probes.Add(new ProbeSample
                    {
                        Name = GetString(item, "name"),
                        Ip = GetString(item, "ip"),
                        Loc = GetString(item, "loc"),
                        Ok = GetBool(item, "ok"),
                        Path = GetString(item, "path"),
                        Fallback = GetBool(item, "fallback"),
                        Recovery = GetBool(item, "recovery"),
                        Attempts = GetInt(item, "attempts"),
                        ElapsedMs = GetLong(item, "elapsedMs"),
                        CurlExit = GetNullableInt(item, "curlExit")
                    });
                }
            }

            DnsSample? dns = null;
            if (root.TryGetProperty("dns", out var dnsEl) && dnsEl.ValueKind == JsonValueKind.Object)
            {
                var servers = ReadStringList(dnsEl, "servers");
                var bad = ReadStringList(dnsEl, "bad");
                dns = new DnsSample
                {
                    Timestamp = GetDateTimeOffset(dnsEl, "ts"),
                    Enabled = GetBool(dnsEl, "enabled"),
                    Status = NormalizeToken(GetString(dnsEl, "status"), "unknown"),
                    ServerCount = servers.Count,
                    BadCount = bad.Count,
                    GeoMissing = GetInt(dnsEl, "geoMissing"),
                    Note = GetString(dnsEl, "note"),
                    Servers = servers,
                    BadEntries = bad
                };
            }

            WebRtcSample? webrtc = null;
            if (root.TryGetProperty("webrtc", out var wEl) && wEl.ValueKind == JsonValueKind.Object)
            {
                webrtc = new WebRtcSample
                {
                    Timestamp = GetDateTimeOffset(wEl, "ts"),
                    Enabled = GetBool(wEl, "enabled"),
                    Status = NormalizeToken(GetString(wEl, "status"), "unknown"),
                    Ip = GetString(wEl, "ip"),
                    Note = GetString(wEl, "note"),
                    MismatchCount = GetInt(wEl, "mismatchCount"),
                    RejectVerified = GetBool(wEl, "rejectVerified"),
                    FirewallVerified = GetBool(wEl, "firewallVerified")
                };
            }

            FirewallAuditRecord? embeddedFw = null;
            if (root.TryGetProperty("firewall", out var fwEl) && fwEl.ValueKind == JsonValueKind.Object)
            {
                embeddedFw = ParseFirewallObject(fwEl, DataFileStatus.Ok);
            }

            return new GuardStateRecord
            {
                Version = GetString(root, "version"),
                Blocked = blocked,
                Manual = GetBool(root, "manual"),
                Since = GetDateTimeOffset(root, "since"),
                Reasons = ReadStringList(root, "reasons"),
                OkStreak = GetInt(root, "okStreak"),
                FailStreak = GetInt(root, "failStreak"),
                RecoveryGoal = GetInt(root, "recoveryGoal"),
                LastCheck = GetDateTimeOffset(root, "lastCheck"),
                LastAttempt = GetDateTimeOffset(root, "lastAttempt"),
                LastComplete = GetDateTimeOffset(root, "lastComplete"),
                LastVerified = GetDateTimeOffset(root, "lastVerified"),
                LastVerdictOk = GetBool(root, "lastVerdictOk"),
                CriticalOk = GetBool(root, "criticalOk"),
                PendingClear = GetBool(root, "pendingClear"),
                Verdict = NormalizeVerdict(GetString(root, "verdict")),
                Route = NormalizeRoute(GetString(root, "route")),
                Enforcement = GetString(root, "enforcement"),
                EnforcementError = GetString(root, "enforcementError"),
                LastProblems = ReadStringList(root, "lastProblems"),
                Warnings = ReadStringList(root, "warnings"),
                Probes = probes,
                Dns = dns,
                WebRtc = webrtc,
                EmbeddedFirewall = embeddedFw,
                FileStatus = DataFileStatus.Ok
            };
        }
        catch
        {
            return new GuardStateRecord { FileStatus = DataFileStatus.Corrupt };
        }
    }

    public static HeartbeatRecord ReadHeartbeatFile(string dir)
    {
        var read = SafeFileReader.ReadTextShared(dir, "heartbeat.json", SafeFileReader.MaxHeartbeatBytes);
        if (!read.IsOk)
            return new HeartbeatRecord { FileStatus = read.Status };

        try
        {
            using var doc = JsonDocument.Parse(read.Content);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return new HeartbeatRecord { FileStatus = DataFileStatus.Corrupt };

            return new HeartbeatRecord
            {
                Timestamp = GetDateTimeOffset(root, "ts"),
                StartedAt = GetDateTimeOffset(root, "startedAt"),
                Pid = GetNullableInt(root, "pid"),
                Mode = GetString(root, "mode"),
                Version = GetString(root, "version"),
                FileStatus = DataFileStatus.Ok
            };
        }
        catch
        {
            return new HeartbeatRecord { FileStatus = DataFileStatus.Corrupt };
        }
    }

    public static FirewallAuditRecord ReadFirewallFile(string dir, FirewallAuditRecord? fallbackEmbedded)
    {
        var read = SafeFileReader.ReadTextShared(dir, "firewall.json", SafeFileReader.MaxFirewallBytes);
        if (!read.IsOk)
        {
            if (read.Status == DataFileStatus.Missing && fallbackEmbedded is not null)
                return fallbackEmbedded;
            return new FirewallAuditRecord { FileStatus = read.Status, Status = "unknown", Note = "未找到或无法读取防火墙核验记录" };
        }

        try
        {
            using var doc = JsonDocument.Parse(read.Content);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return new FirewallAuditRecord { FileStatus = DataFileStatus.Corrupt, Status = "unknown", Note = "防火墙核验文件损坏" };

            return ParseFirewallObject(doc.RootElement, DataFileStatus.Ok);
        }
        catch
        {
            return new FirewallAuditRecord { FileStatus = DataFileStatus.Corrupt, Status = "unknown", Note = "防火墙核验文件无法解析" };
        }
    }

    private static FirewallAuditRecord ParseFirewallObject(JsonElement el, DataFileStatus status)
    {
        return new FirewallAuditRecord
        {
            Status = NormalizeToken(GetString(el, "status"), "unknown"),
            Version = GetString(el, "version"),
            Note = GetString(el, "note"),
            Ipv4 = GetBool(el, "ipv4"),
            Ipv6 = GetBool(el, "ipv6"),
            Udp = GetBool(el, "udp"),
            Timestamp = GetDateTimeOffset(el, "ts"),
            FileStatus = status
        };
    }

    public static (List<RoundRecord> Rounds, DataFileStatus Status, bool Partial) ReadRoundsFiles(string dir)
    {
        var list = new List<RoundRecord>();
        bool partial = false;
        bool anyPresent = false;
        bool anyCorrupt = false;

        foreach (var file in new[] { "rounds.1.jsonl", "rounds.jsonl" })
        {
            var read = SafeFileReader.ReadTextShared(dir, file, SafeFileReader.MaxRoundsBytes);
            if (read.Status == DataFileStatus.Missing)
                continue;

            anyPresent = true;
            if (!read.IsOk)
            {
                partial = true;
                anyCorrupt = true;
                continue;
            }

            foreach (var rawLine in read.Content.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.Length == 0) continue;
                if (line.Length > 16384)
                {
                    partial = true;
                    continue;
                }

                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var r = doc.RootElement;
                    if (r.ValueKind != JsonValueKind.Object)
                    {
                        partial = true;
                        continue;
                    }

                    int v = GetInt(r, "v");
                    var ts = GetDateTimeOffset(r, "ts");
                    var verdict = GetString(r, "verdict");
                    if (v != 1 || !ts.HasValue || (verdict != "pass" && verdict != "fail" && verdict != "unknown"))
                    {
                        partial = true;
                        continue;
                    }

                    var probes = new List<RoundProbeMetric>();
                    if (r.TryGetProperty("probes", out var pEl))
                    {
                        foreach (var p in EnumerateObjectOrArray(pEl))
                        {
                            if (p.ValueKind != JsonValueKind.Object)
                            {
                                partial = true;
                                continue;
                            }

                            if (!p.TryGetProperty("ok", out var okP) || (okP.ValueKind != JsonValueKind.True && okP.ValueKind != JsonValueKind.False) ||
                                !p.TryGetProperty("fallback", out var fbP) || (fbP.ValueKind != JsonValueKind.True && fbP.ValueKind != JsonValueKind.False))
                            {
                                partial = true;
                                continue;
                            }

                            probes.Add(new RoundProbeMetric
                            {
                                Name = GetString(p, "name"),
                                Ok = okP.GetBoolean(),
                                Fallback = fbP.GetBoolean(),
                                Attempts = GetInt(p, "attempts"),
                                ElapsedMs = GetInt(p, "elapsedMs"),
                                CurlExit = GetNullableInt(p, "curlExit")
                            });
                        }
                    }

                    list.Add(new RoundRecord
                    {
                        SchemaVersion = v,
                        Timestamp = ts.Value,
                        Verdict = verdict,
                        Route = NormalizeRoute(GetString(r, "route")),
                        Blocked = GetBool(r, "blocked"),
                        Action = NormalizeToken(GetString(r, "action"), "hold"),
                        Dns = NormalizeToken(GetString(r, "dns"), "unknown"),
                        Stun = NormalizeToken(GetString(r, "stun"), "unknown"),
                        Codes = ReadStringList(r, "codes"),
                        Probes = probes
                    });
                }
                catch
                {
                    partial = true;
                }
            }
        }

        if (!anyPresent)
            return (list, DataFileStatus.Missing, false);

        var status = partial ? (anyCorrupt && list.Count == 0 ? DataFileStatus.Corrupt : DataFileStatus.Partial) : DataFileStatus.Ok;
        return (list, status, partial);
    }

    public static (List<string> Lines, DataFileStatus Status, bool Partial) ReadLogFiles(string dir)
    {
        var lines = new List<string>();
        bool partial = false;
        bool anyPresent = false;
        bool anyReadable = false;

        foreach (var file in new[] { "guard.log.1", "guard.log" })
        {
            var read = SafeFileReader.ReadTextShared(dir, file, SafeFileReader.MaxLogBytes);
            if (read.Status == DataFileStatus.Missing)
                continue;

            anyPresent = true;
            if (!read.IsOk)
            {
                partial = true;
                continue;
            }

            anyReadable = true;
            foreach (var raw in read.Content.Split('\n'))
            {
                var trimmed = raw.TrimEnd('\r');
                if (trimmed.Length > 0)
                    lines.Add(trimmed);
            }
        }

        if (!anyPresent)
            return (lines, DataFileStatus.Missing, false);

        var status = !anyReadable ? DataFileStatus.Corrupt : (partial ? DataFileStatus.Partial : DataFileStatus.Ok);
        return (lines, status, partial);
    }

    private static IEnumerable<JsonElement> EnumerateObjectOrArray(JsonElement el)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
                yield return item;
        }
        else if (el.ValueKind == JsonValueKind.Object)
        {
            yield return el;
        }
    }

    private static List<string> ReadStringList(JsonElement parent, string prop)
    {
        var list = new List<string>();
        if (!parent.TryGetProperty(prop, out var el))
            return list;

        if (el.ValueKind == JsonValueKind.String)
        {
            var s = el.GetString();
            if (!string.IsNullOrEmpty(s)) list.Add(s);
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrEmpty(s)) list.Add(s);
                }
            }
        }
        return list;
    }

    private static string GetString(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return string.Empty;
        return v.ValueKind == JsonValueKind.String ? (v.GetString() ?? string.Empty) : string.Empty;
    }

    private static bool GetBool(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return false;
        return v.ValueKind == JsonValueKind.True;
    }

    private static int GetInt(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return 0;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i)) return i;
        return 0;
    }

    private static long GetLong(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return 0;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var l)) return l;
        return 0;
    }

    private static int? GetNullableInt(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i)) return i;
        return null;
    }

    private static DateTimeOffset? GetDateTimeOffset(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v) || v.ValueKind != JsonValueKind.String)
            return null;

        var raw = v.GetString();
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dto))
            return dto;

        return null;
    }

    private static string NormalizeToken(string val, string fallback) =>
        string.IsNullOrWhiteSpace(val) ? fallback : val.Trim();

    private static string NormalizeVerdict(string val) => val switch
    {
        "pass" => "pass",
        "fail" => "fail",
        _ => "unknown"
    };

    private static string NormalizeRoute(string val) => val switch
    {
        "proxy" => "proxy",
        "system" => "system",
        _ => "unknown"
    };
}
