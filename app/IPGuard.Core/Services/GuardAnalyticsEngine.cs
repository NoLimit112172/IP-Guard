using System.Globalization;
using System.Text.RegularExpressions;
using IPGuard.Core.Models;

namespace IPGuard.Core.Services;

public static partial class GuardAnalyticsEngine
{
    private const string LogTimestampFormat = "yyyy-MM-dd HH:mm:ss";

    [GeneratedRegex(@"^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) \[(?:INFO|WARN|ERROR)\] (.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex LogLineRegex();

    [GeneratedRegex(@"^BLOCK: (auto|manual|stale|reconcile)\s+([A-Z_]+)\b", RegexOptions.CultureInvariant)]
    private static partial Regex BlockLineRegex();

    [GeneratedRegex(@"^UNBLOCK: (auto|manual)\b", RegexOptions.CultureInvariant)]
    private static partial Regex UnblockLineRegex();

    [GeneratedRegex(@"^CHECK (pass|fail|unknown) paths=(\w+) probes=(\d{1,3})/(\d{1,3})\b", RegexOptions.CultureInvariant)]
    private static partial Regex CheckLineRegex();

    [GeneratedRegex(@"\bDNS_UNKNOWN\b", RegexOptions.CultureInvariant)]
    private static partial Regex DnsUnknownRegex();

    [GeneratedRegex(@"\bTUNNEL_DOWN\b", RegexOptions.CultureInvariant)]
    private static partial Regex TunnelDownRegex();

    [GeneratedRegex(@"\bclaudeMiss=\d+\b", RegexOptions.CultureInvariant)]
    private static partial Regex ClaudeMissRegex();

    public static WindowAnalytics AnalyzeWindow(
        IReadOnlyList<string> rawLogLines,
        bool partialLogData,
        IReadOnlyList<RoundRecord> rounds,
        bool partialRoundData,
        DateTimeOffset now,
        TimeSpan window,
        string windowLabel)
    {
        var from = now - window;
        var inv = CultureInfo.InvariantCulture;
        var localNow = now.ToLocalTime();
        var localFrom = from.ToLocalTime();
        var startKey = localFrom.ToString(LogTimestampFormat, inv);
        var endKey = localNow.ToString(LogTimestampFormat, inv);

        int blocks = 0, automatic = 0, manual = 0, clears = 0;
        int allDown = 0, claudeOnly = 0, unknownChecks = 0, dnsUnknown = 0, networkChanges = 0;
        bool sawEvents = false;
        bool active = false;
        DateTimeOffset? lastBlockAt = null;
        DateTimeOffset? lastClearAt = null;

        var timelineEvents = new List<LogIncidentEvent>();
        var incidents = new List<CircuitBreakerIncident>();
        CircuitBreakerIncident? currentIncident = null;
        var failedChecks = new List<CheckLogEntry>();

        foreach (var raw in rawLogLines)
        {
            var row = raw.TrimEnd('\r');
            if (row.Length < 26 || row.Length > 16384)
                continue;

            var stamp = row[..19];
            if (string.CompareOrdinal(stamp, endKey) > 0)
                continue;

            bool inRange = string.CompareOrdinal(stamp, startKey) >= 0;
            if (!inRange && !row.Contains("BLOCK:", StringComparison.Ordinal) && !row.Contains("UNBLOCK:", StringComparison.Ordinal))
                continue;

            var m = LogLineRegex().Match(row);
            if (!m.Success)
                continue;

            if (!DateTime.TryParseExact(stamp, LogTimestampFormat, inv, DateTimeStyles.AssumeLocal, out var parsedLocal))
                continue;

            var when = new DateTimeOffset(parsedLocal);
            var msg = m.Groups[2].Value;

            var bm = BlockLineRegex().Match(msg);
            if (bm.Success)
            {
                var kind = bm.Groups[1].Value;
                var code = bm.Groups[2].Value;
                var label = GuardCanonicalLabels.GetReasonLabel(code);

                if (inRange)
                    sawEvents = true;

                if (!active)
                {
                    active = true;
                    if (inRange)
                    {
                        blocks++;
                        if (kind == "manual") manual++; else automatic++;
                        lastBlockAt = when;
                        timelineEvents.Add(new LogIncidentEvent
                        {
                            Timestamp = when,
                            IsBlock = true,
                            Kind = kind,
                            ReasonCode = code,
                            ReasonLabel = label
                        });
                        currentIncident = new CircuitBreakerIncident
                        {
                            BlockedAt = when,
                            Kind = kind,
                            ReasonCode = code,
                            ReasonLabel = label,
                            IsActive = true
                        };
                        incidents.Add(currentIncident);
                    }
                    else
                    {
                        // Incident began before the window; track it so an in-window UNBLOCK links cleanly.
                        currentIncident = new CircuitBreakerIncident
                        {
                            BlockedAt = when,
                            Kind = kind,
                            ReasonCode = code,
                            ReasonLabel = label,
                            IsActive = true
                        };
                    }
                }
                continue;
            }

            var um = UnblockLineRegex().Match(msg);
            if (um.Success)
            {
                var unblockKind = um.Groups[1].Value;
                if (inRange)
                {
                    sawEvents = true;
                    if (active)
                    {
                        clears++;
                        lastClearAt = when;
                        timelineEvents.Add(new LogIncidentEvent
                        {
                            Timestamp = when,
                            IsBlock = false,
                            Kind = unblockKind,
                            ReasonCode = "UNBLOCK",
                            ReasonLabel = unblockKind == "manual" ? "手动解除熔断" : "自动解除熔断"
                        });

                        if (currentIncident is not null)
                        {
                            var resolved = new CircuitBreakerIncident
                            {
                                BlockedAt = currentIncident.BlockedAt,
                                UnblockedAt = when,
                                Kind = currentIncident.Kind,
                                ReasonCode = currentIncident.ReasonCode,
                                ReasonLabel = currentIncident.ReasonLabel,
                                UnblockKind = unblockKind,
                                IsActive = false
                            };
                            var idx = incidents.IndexOf(currentIncident);
                            if (idx >= 0) incidents[idx] = resolved;
                            else incidents.Add(resolved);
                        }
                    }
                }
                active = false;
                currentIncident = null;
                continue;
            }

            if (!inRange)
                continue;

            var cm = CheckLineRegex().Match(msg);
            if (cm.Success)
            {
                sawEvents = true;
                var verdict = cm.Groups[1].Value;
                var route = cm.Groups[2].Value;
                int ok = int.Parse(cm.Groups[3].Value, inv);
                int total = int.Parse(cm.Groups[4].Value, inv);

                bool isUnknown = verdict == "unknown";
                bool isDnsUnknown = DnsUnknownRegex().IsMatch(msg);
                bool isAllDown = ok == 0 && total >= 2 && TunnelDownRegex().IsMatch(msg);
                bool isClaudeOnly = total > 1 && ok == total - 1 && ClaudeMissRegex().IsMatch(msg);

                if (isUnknown) unknownChecks++;
                if (isDnsUnknown) dnsUnknown++;
                if (isAllDown) allDown++;
                if (isClaudeOnly) claudeOnly++;

                if (verdict != "pass" || isAllDown || isClaudeOnly || isDnsUnknown)
                {
                    var codes = ExtractCanonicalCodesFromCheckLine(msg);
                    failedChecks.Add(new CheckLogEntry
                    {
                        Timestamp = when,
                        Verdict = verdict,
                        Route = route,
                        OkProbes = ok,
                        TotalProbes = total,
                        IsAllDown = isAllDown,
                        IsClaudeOnly = isClaudeOnly,
                        IsDnsUnknown = isDnsUnknown,
                        Codes = codes
                    });
                }
                continue;
            }

            if (msg.StartsWith("网络发生变化或系统唤醒", StringComparison.Ordinal))
            {
                sawEvents = true;
                networkChanges++;
            }
        }

        // Probe statistics & time series from rounds.jsonl + rounds.1.jsonl
        var accumulators = new Dictionary<string, ProbeAccumulator>(StringComparer.Ordinal);
        foreach (var (id, label) in GuardCanonicalLabels.OrderedProbes)
        {
            accumulators[id] = new ProbeAccumulator(id, label);
        }

        int roundCount = 0, passRounds = 0, failRounds = 0, unknownRounds = 0;
        DateTimeOffset? firstRound = null, lastRound = null;
        var filteredRounds = new List<RoundRecord>();

        foreach (var r in rounds)
        {
            if (r.Timestamp < from || r.Timestamp > now)
                continue;

            filteredRounds.Add(r);
            roundCount++;
            if (r.Verdict == "pass") passRounds++;
            else if (r.Verdict == "fail") failRounds++;
            else unknownRounds++;

            if (!firstRound.HasValue || r.Timestamp < firstRound.Value) firstRound = r.Timestamp;
            if (!lastRound.HasValue || r.Timestamp > lastRound.Value) lastRound = r.Timestamp;

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in r.Probes)
            {
                if (!accumulators.TryGetValue(p.Name, out var acc) || !seen.Add(p.Name))
                    continue;

                acc.Total++;
                if (p.Attempts > 1) acc.MultiAttempt++;
                if (p.Ok)
                {
                    if (p.Fallback)
                    {
                        acc.BackupOk++;
                    }
                    else
                    {
                        acc.PrimaryOk++;
                        if (p.ElapsedMs > 0 && p.ElapsedMs < 600_000)
                            acc.PrimaryTimes.Add(p.ElapsedMs);
                    }
                }
                else
                {
                    switch (p.CurlExit)
                    {
                        case 7: acc.ConnectErrors++; break;
                        case 28: acc.TimeoutErrors++; break;
                        case 35: acc.TlsErrors++; break;
                        default: acc.OtherErrors++; break;
                    }
                }
            }
        }

        filteredRounds.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));

        var probeStats = new List<ProbeWindowStats>();
        foreach (var (id, _) in GuardCanonicalLabels.OrderedProbes)
        {
            var acc = accumulators[id];
            int? median = null, p95 = null;
            if (acc.PrimaryTimes.Count > 0)
            {
                acc.PrimaryTimes.Sort();
                median = acc.PrimaryTimes[Math.Max(0, (int)Math.Ceiling(acc.PrimaryTimes.Count * 0.50) - 1)];
                p95 = acc.PrimaryTimes[Math.Max(0, (int)Math.Ceiling(acc.PrimaryTimes.Count * 0.95) - 1)];
            }

            probeStats.Add(new ProbeWindowStats
            {
                Id = acc.Id,
                Label = acc.Label,
                TotalRounds = acc.Total,
                PrimaryOk = acc.PrimaryOk,
                BackupOk = acc.BackupOk,
                MultiAttemptRounds = acc.MultiAttempt,
                ConnectErrors = acc.ConnectErrors,
                TimeoutErrors = acc.TimeoutErrors,
                TlsErrors = acc.TlsErrors,
                OtherErrors = acc.OtherErrors,
                MedianMs = median,
                P95Ms = p95
            });
        }

        // Build latency trend series (downsample evenly if > 160 points so chart stays sharp and smooth)
        var series = BuildLatencySeries(filteredRounds, maxPoints: 140);

        // Newest-first for UI display in incidents & failed checks
        incidents.Reverse();
        failedChecks.Reverse();

        return new WindowAnalytics
        {
            Window = window,
            WindowLabel = windowLabel,
            From = from,
            To = now,
            HasLogEvents = sawEvents,
            HasRoundRecords = roundCount > 0,
            PartialLogData = partialLogData,
            PartialRoundData = partialRoundData,
            FirstRoundTimestamp = firstRound,
            LastRoundTimestamp = lastRound,
            RoundCount = roundCount,
            PassRounds = passRounds,
            FailRounds = failRounds,
            UnknownRounds = unknownRounds,
            Blocks = blocks,
            AutomaticBlocks = automatic,
            ManualBlocks = manual,
            Clears = clears,
            AllDownChecks = allDown,
            ClaudeOnlyChecks = claudeOnly,
            UnknownChecks = unknownChecks,
            DnsUnknownChecks = dnsUnknown,
            NetworkChanges = networkChanges,
            LastBlockAt = lastBlockAt,
            LastClearAt = lastClearAt,
            TimelineEvents = timelineEvents,
            Incidents = incidents,
            FailedOrUnknownChecks = failedChecks,
            ProbeStats = probeStats,
            LatencySeries = series
        };
    }

    private static List<LatencyPoint> BuildLatencySeries(List<RoundRecord> sortedRounds, int maxPoints)
    {
        var result = new List<LatencyPoint>();
        if (sortedRounds.Count == 0)
            return result;

        int step = sortedRounds.Count <= maxPoints ? 1 : (int)Math.Ceiling((double)sortedRounds.Count / maxPoints);
        for (int i = 0; i < sortedRounds.Count; i += step)
        {
            var r = sortedRounds[i];
            int? claudeMs = null, openaiMs = null, cfMs = null, cnMs = null;
            bool claudeOk = false, openaiOk = false, cfOk = false, cnOk = false;

            foreach (var p in r.Probes)
            {
                int? ms = (p.ElapsedMs > 0 && p.ElapsedMs < 600_000) ? p.ElapsedMs : null;
                switch (p.Name)
                {
                    case "claude":
                        claudeMs = ms;
                        claudeOk = p.Ok;
                        break;
                    case "openai":
                        openaiMs = ms;
                        openaiOk = p.Ok;
                        break;
                    case "cloudflare":
                        cfMs = ms;
                        cfOk = p.Ok;
                        break;
                    case "cn":
                        cnMs = ms;
                        cnOk = p.Ok;
                        break;
                }
            }

            result.Add(new LatencyPoint
            {
                Timestamp = r.Timestamp,
                Verdict = r.Verdict,
                ClaudeMs = claudeMs,
                OpenAiMs = openaiMs,
                CloudflareMs = cfMs,
                CnMs = cnMs,
                ClaudeOk = claudeOk,
                OpenAiOk = openaiOk,
                CloudflareOk = cfOk,
                CnOk = cnOk
            });
        }

        // Always include the latest point if skipped by step
        if (step > 1 && sortedRounds.Count > 1)
        {
            var last = sortedRounds[^1];
            if (result.Count == 0 || result[^1].Timestamp != last.Timestamp)
            {
                result.Add(BuildSinglePoint(last));
            }
        }

        return result;
    }

    private static LatencyPoint BuildSinglePoint(RoundRecord r)
    {
        int? claudeMs = null, openaiMs = null, cfMs = null, cnMs = null;
        bool claudeOk = false, openaiOk = false, cfOk = false, cnOk = false;
        foreach (var p in r.Probes)
        {
            int? ms = (p.ElapsedMs > 0 && p.ElapsedMs < 600_000) ? p.ElapsedMs : null;
            switch (p.Name)
            {
                case "claude": claudeMs = ms; claudeOk = p.Ok; break;
                case "openai": openaiMs = ms; openaiOk = p.Ok; break;
                case "cloudflare": cfMs = ms; cfOk = p.Ok; break;
                case "cn": cnMs = ms; cnOk = p.Ok; break;
            }
        }
        return new LatencyPoint
        {
            Timestamp = r.Timestamp,
            Verdict = r.Verdict,
            ClaudeMs = claudeMs,
            OpenAiMs = openaiMs,
            CloudflareMs = cfMs,
            CnMs = cnMs,
            ClaudeOk = claudeOk,
            OpenAiOk = openaiOk,
            CloudflareOk = cfOk,
            CnOk = cnOk
        };
    }

    private static List<string> ExtractCanonicalCodesFromCheckLine(string msg)
    {
        var codes = new List<string>();
        foreach (var key in GuardCanonicalLabels.ReasonLabels.Keys)
        {
            if (msg.Contains(key, StringComparison.Ordinal))
                codes.Add(key);
        }
        return codes;
    }

    private sealed class ProbeAccumulator(string id, string label)
    {
        public string Id { get; } = id;
        public string Label { get; } = label;
        public int Total;
        public int PrimaryOk;
        public int BackupOk;
        public int MultiAttempt;
        public int ConnectErrors;
        public int TimeoutErrors;
        public int TlsErrors;
        public int OtherErrors;
        public List<int> PrimaryTimes { get; } = new();
    }
}
