using System.Text.RegularExpressions;
using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.Service.Probes;

public sealed class ProbeCheckpointStore
{
    private readonly object _gate = new();
    private EngineVerdictInput? _latest;
    private bool _isUrgent;

    public void Save(EngineVerdictInput checkpoint, bool urgent)
    {
        lock (_gate)
        {
            // Never allow a non-urgent partial checkpoint to overwrite an already-confirmed urgent leak!
            if (_isUrgent && !urgent)
                return;
            _latest = checkpoint;
            _isUrgent = urgent;
        }
    }

    public (EngineVerdictInput? Checkpoint, bool Urgent) Read()
    {
        lock (_gate)
            return (_latest, _isUrgent);
    }
}

/// <summary>
/// Production-grade 4-probe parallel orchestrator (faithful C# port of reference/checks.ps1).
/// - Runs via IHttpProbeTransport / IGeoLookupClient / IDnsLeakProbeClient / IStunProbeClient ports.
/// - Enforces fixed route (no silent direct fallback when proxy fails), immediate urgent leak abort,
///   evidence checkpointing before auxiliary checks, safe hosts-bypass recovery for blocked Claude checks,
///   and strict curl-compatible error classification.
/// </summary>
public sealed partial class ProbeOrchestrator
{
    private readonly GuardServiceConfig _config;
    private readonly IClock _clock;
    private readonly IProxyPolicyResolver _proxyResolver;
    private readonly IHttpProbeTransport _http;
    private readonly IGeoLookupClient _geo;
    private readonly IDnsLeakProbeClient _dns;
    private readonly IStunProbeClient _stun;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (IReadOnlyList<string> Ips, DateTimeOffset ExpiresAt)> _dohCache = new(StringComparer.OrdinalIgnoreCase);
    private sealed record MismatchStreak(EngineWebRtcInput Sample, int Count);
    private MismatchStreak? _mismatch;

    [GeneratedRegex(@"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex RegexIpv4();

    [GeneratedRegex(@"^[A-Za-z]{2}$", RegexOptions.CultureInvariant)]
    private static partial Regex CountryCodeRegex();

    public ProbeOrchestrator(
        GuardServiceConfig config,
        IClock clock,
        IProxyPolicyResolver proxyResolver,
        IHttpProbeTransport http,
        IGeoLookupClient geo,
        IDnsLeakProbeClient dns,
        IStunProbeClient stun)
    {
        _config = config;
        _clock = clock;
        _proxyResolver = proxyResolver;
        _http = http;
        _geo = geo;
        _dns = dns;
        _stun = stun;
    }

    public async Task<EngineVerdictInput> ExecuteRoundAsync(
        EngineState prior,
        string actionId,
        bool forceRefresh,
        Func<CancellationToken, Task<FirewallAuditOutcome>> auditFirewallAsync,
        ProbeCheckpointStore checkpoint,
        CancellationToken ct)
    {
        var startNow = _clock.Now;
        var roundId = Guid.NewGuid().ToString("N");
        var deadline = startNow.AddSeconds(Math.Max(8, _config.Policy.RoundTimeoutSec - 4));

        var route = _proxyResolver.Resolve(_config);
        if (!route.Valid || route.RouteKind is not ("proxy" or "system") ||
            (route.RouteKind == "system" && _config.RoutePolicy != NetworkRoutePolicy.SystemRoute))
        {
            return new EngineVerdictInput
            {
                RoundId = roundId,
                ActionId = actionId,
                Timestamp = startNow,
                Ok = false,
                CriticalOk = false,
                Verdict = "unknown",
                Route = "unknown",
                Warnings = new[] { $"PROXY_UNKNOWN: {route.ErrorCode ?? "无法核对系统代理"}" }
            };
        }

        int baseTimeout = Math.Clamp(_config.Policy.RequestTimeoutSec, 2, 12);
        var required = _config.Policy.RequiredProbes.Count > 0
            ? _config.Policy.RequiredProbes
            : new[] { "claude" };
        int minSuccess = Math.Max(2, _config.Policy.MinSuccessfulProbes);
        bool blockedNow = prior.Blocked;
        bool mustRefresh = forceRefresh || blockedNow || !prior.CriticalOk || !string.Equals(prior.Route, route.RouteKind, StringComparison.Ordinal);

        // Execute enabled probes concurrently; abort immediately if an urgent IP_MISMATCH or IPV6_EXIT is confirmed!
        var enabledProbes = _config.Probes.Where(p => p.Enabled).ToList();
        using var groupCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var probeTasks = enabledProbes
            .Select(p => RunSingleProbeAsync(p, route, required, blockedNow, baseTimeout, deadline, groupCts.Token))
            .ToList();

        var completedProbes = new List<EngineProbeInput>(enabledProbes.Count);
        var pendingTasks = new List<Task<EngineProbeInput>>(probeTasks);

        while (pendingTasks.Count > 0)
        {
            var finished = await Task.WhenAny(pendingTasks);
            pendingTasks.Remove(finished);

            EngineProbeInput sample;
            try
            {
                sample = await finished;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                break;
            }

            completedProbes.Add(sample);

            // Urgent leak short-circuit: the instant two completed probes disagree on exit IP or reveal IPv6,
            // publish urgent evidence and cancel remaining hung probes immediately!
            var earlyGood = completedProbes.Where(x => x.Ok).ToList();
            var earlyConflicts = DetectExitConflicts(earlyGood);
            if (earlyConflicts.Count > 0)
            {
                var urgentVerdict = new EngineVerdictInput
                {
                    RoundId = roundId,
                    ActionId = actionId,
                    Timestamp = _clock.Now,
                    Ok = false,
                    CriticalOk = false,
                    Verdict = "fail",
                    Route = route.RouteKind,
                    Probes = completedProbes.ToList(),
                    Problems = earlyConflicts,
                    Warnings = BuildProbeWarnings(completedProbes)
                };
                checkpoint.Save(urgentVerdict, urgent: true);
                groupCts.Cancel();
                return urgentVerdict;
            }
        }

        // Assemble probe verdicts
        var warnings = BuildProbeWarnings(completedProbes);
        var problems = new List<string>();
        bool uncertain = false;

        var good = completedProbes.Where(p => p.Ok).ToList();
        var primaryOkNames = good.Where(p => !p.Fallback).Select(p => p.Name).Distinct(StringComparer.Ordinal).ToHashSet(StringComparer.Ordinal);
        var missingRequired = required.Where(r => !primaryOkNames.Contains(r)).ToList();
        var uniqueIps = good.Where(p => !string.IsNullOrEmpty(p.Ip)).Select(p => p.Ip).Distinct(StringComparer.Ordinal).ToList();

        if (good.Count == 0)
        {
            problems.Add("TUNNEL_DOWN: 所有出口探测均失败");
            return new EngineVerdictInput
            {
                RoundId = roundId,
                ActionId = actionId,
                Timestamp = _clock.Now,
                Ok = false,
                CriticalOk = false,
                Verdict = "fail",
                Route = route.RouteKind,
                Probes = completedProbes,
                Problems = problems,
                Warnings = warnings
            };
        }

        if (missingRequired.Count > 0 || primaryOkNames.Count < minSuccess)
        {
            uncertain = true;
            warnings.Add("COVERAGE: 主探针不足，缺失必需项 " + string.Join(",", missingRequired));
        }

        problems.AddRange(DetectExitConflicts(good));
        if (problems.Count > 0)
        {
            var failVerdict = new EngineVerdictInput
            {
                RoundId = roundId,
                ActionId = actionId,
                Timestamp = _clock.Now,
                Ok = false,
                CriticalOk = false,
                Verdict = "fail",
                Route = route.RouteKind,
                Probes = completedProbes,
                Problems = problems,
                Warnings = warnings
            };
            checkpoint.Save(failVerdict, urgent: true);
            return failVerdict;
        }

        // Preserve non-passing evidence BEFORE geo/DNS/STUN so a late auxiliary timeout never wipes a Claude miss!
        if (missingRequired.Contains("claude", StringComparer.Ordinal))
        {
            var partialWarn = warnings.Concat(new[] { "PARTIAL_CHECK: 辅助检查未完成" }).ToList();
            checkpoint.Save(new EngineVerdictInput
            {
                RoundId = roundId,
                ActionId = actionId,
                Timestamp = _clock.Now,
                Ok = false,
                CriticalOk = false,
                Verdict = "unknown",
                Route = route.RouteKind,
                Probes = completedProbes,
                Problems = Array.Empty<string>(),
                Warnings = partialWarn
            }, urgent: false);
        }

        // Geo verification
        foreach (var ip in uniqueIps)
        {
            var g = await _geo.LookupSingleAsync(ip, route, deadline, ct);
            if (!g.Found || !CountryCodeRegex().IsMatch(g.CountryCode))
            {
                uncertain = true;
                warnings.Add("GEO_UNKNOWN: 地区未核实");
                continue;
            }

            if (!_config.Policy.IsCountryAllowed(g.CountryCode))
            {
                problems.Add("GEO: 出口地区不在允许列表");
            }

            bool hasLocConflict = good.Any(p =>
                string.Equals(p.Ip, ip, StringComparison.Ordinal) &&
                !string.IsNullOrEmpty(p.Loc) &&
                !string.Equals(p.Loc, g.CountryCode, StringComparison.OrdinalIgnoreCase));
            if (hasLocConflict)
            {
                uncertain = true;
                warnings.Add("GEO_CONFLICT: 地区数据源不一致");
            }
        }

        bool criticalOk = !uncertain && problems.Count == 0;
        if (problems.Count > 0)
        {
            var geoFail = new EngineVerdictInput
            {
                RoundId = roundId,
                ActionId = actionId,
                Timestamp = _clock.Now,
                Ok = false,
                CriticalOk = false,
                Verdict = "fail",
                Route = route.RouteKind,
                Probes = completedProbes,
                Problems = problems,
                Warnings = warnings
            };
            checkpoint.Save(geoFail, urgent: true);
            return geoFail;
        }

        // Fast-path: on a 2nd consecutive Claude miss (same route, fresh), return immediately for controller block without waiting on slow auxiliaries.
        if (!blockedNow && missingRequired.Contains("claude", StringComparer.Ordinal) &&
            prior.FailStreak >= 1 && string.Equals(prior.Route, route.RouteKind, StringComparison.Ordinal))
        {
            double prevAge = GuardRuleEngine.GetAgeSeconds(prior.LastComplete, _clock.Now);
            if (prevAge >= -5 && prevAge <= _config.Policy.StaleSec)
            {
                return new EngineVerdictInput
                {
                    RoundId = roundId,
                    ActionId = actionId,
                    Timestamp = _clock.Now,
                    Ok = false,
                    CriticalOk = false,
                    Verdict = "unknown",
                    Route = route.RouteKind,
                    Probes = completedProbes,
                    Problems = Array.Empty<string>(),
                    Warnings = warnings
                };
            }
        }

        var oldIps = prior.Probes.Where(p => p.Ok && !string.IsNullOrEmpty(p.Ip)).Select(p => p.Ip).Distinct(StringComparer.Ordinal).ToList();
        if (oldIps.Count != 1 || !string.Equals(uniqueIps[0], oldIps[0], StringComparison.Ordinal))
            mustRefresh = true;

        // Run independent auxiliary checks together. Use a shared deadline that leaves time
        // for persisting the verdict even on a slow resolver or firewall audit.
        EngineDnsInput? dnsInput = null;
        EngineWebRtcInput? stunInput = null;
        using var auxCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var available = deadline - _clock.Now;
        if (available <= TimeSpan.Zero) auxCts.Cancel();
        else auxCts.CancelAfter(available);
        var stunDue = _config.Policy.WebRtcEnabled &&
            (mustRefresh || IsStunDue(prior.WebRtc, _config.Policy.WebRtcIntervalSec));
        var stunTask = stunDue ? RunStunAsync() : null;

        async Task<StunProbeOutcome> RunStunAsync()
        {
            try
            {
                auxCts.Token.ThrowIfCancellationRequested();
                return await _stun.CheckAsync(uniqueIps, auditFirewallAsync, deadline, auxCts.Token);
            }
            catch (Exception e)
            {
                return new StunProbeOutcome(_clock.Now, true, "unknown", "",
                    e is OperationCanceledException ? "stun-timeout" : "stun-unavailable", false, false);
            }
        }

        if (_config.Policy.DnsEnabled)
        {
            if (mustRefresh || IsSampleDue(prior.Dns?.Timestamp, prior.Dns?.Enabled ?? false, prior.Dns?.Status, _config.Policy.DnsIntervalSec))
            {
                DnsProbeOutcome dOut;
                try
                {
                    auxCts.Token.ThrowIfCancellationRequested();
                    dOut = await _dns.CheckAsync(route, deadline, auxCts.Token);
                }
                catch
                {
                    ct.ThrowIfCancellationRequested();
                    dOut = new DnsProbeOutcome(_clock.Now, true, "unknown", Array.Empty<string>(), Array.Empty<string>(), 0, "no-result");
                }
                dnsInput = new EngineDnsInput
                {
                    Enabled = dOut.Enabled,
                    Status = dOut.Status,
                    Timestamp = dOut.Timestamp,
                    HasServers = dOut.Servers.Count > 0,
                    HasBad = dOut.BadEntries.Count > 0
                };
            }
            else
            {
                dnsInput = prior.Dns;
            }

            if (dnsInput?.Status == "leak")
            {
                problems.Add("DNS_LEAK: 检测到规则禁止的解析器");
                checkpoint.Save(new EngineVerdictInput
                {
                    RoundId = roundId,
                    ActionId = actionId,
                    Timestamp = _clock.Now,
                    Ok = false,
                    CriticalOk = false,
                    Verdict = "fail",
                    Route = route.RouteKind,
                    Probes = completedProbes,
                    Problems = problems.ToList(),
                    Warnings = warnings.ToList(),
                    Dns = dnsInput
                }, urgent: true);
                auxCts.Cancel();
            }
            else if (dnsInput?.Status != "ok")
            {
                uncertain = true;
                warnings.Add("DNS_UNKNOWN: 解析器或归属未能核实");
            }
        }

        if (_config.Policy.WebRtcEnabled && problems.Count == 0)
        {
            if (stunTask is not null)
            {
                var sOut = await stunTask;
                ct.ThrowIfCancellationRequested();
                string finalStunStatus = sOut.Status;
                int mismatchCount = 0;
                if (sOut.Note == "stun-mismatch" && criticalOk && _config.Policy.BlockOnMismatch)
                {
                    var last = Volatile.Read(ref _mismatch);
                    mismatchCount = 1;
                    if (!forceRefresh && last is not null && ReferenceEquals(prior.WebRtc, last.Sample) &&
                        prior.Route == route.RouteKind && oldIps.Count == 1 && oldIps[0] == uniqueIps[0] &&
                        last.Sample.Ip == sOut.MappedIp)
                        mismatchCount += last.Count;
                    if (mismatchCount >= Math.Max(1, _config.Policy.ConfirmMismatch))
                        finalStunStatus = "leak";
                }

                stunInput = new EngineWebRtcInput
                {
                    Enabled = sOut.Enabled,
                    Status = finalStunStatus,
                    Ip = sOut.MappedIp,
                    Note = sOut.Note,
                    Timestamp = sOut.Timestamp,
                    RejectVerified = sOut.RejectVerified,
                    FirewallVerified = sOut.FirewallVerified
                };
                Volatile.Write(ref _mismatch, mismatchCount > 0 ? new MismatchStreak(stunInput, mismatchCount) : null);
            }
            else
            {
                stunInput = prior.WebRtc;
            }

            bool stunProtected = stunInput is not null &&
                                 (stunInput.Status == "protected" ||
                                  new GuardRuleEngine(_config.Policy).IsVerifiedReject(stunInput));

            if (stunInput?.Status == "leak")
            {
                problems.Add("WEBRTC_LEAK: UDP 映射与 HTTP 出口持续不一致");
            }
            else if (!stunProtected)
            {
                uncertain = true;
                warnings.Add("STUN_UNKNOWN: " + (string.IsNullOrEmpty(stunInput?.Note) ? "stun-unverified" : stunInput.Note));
            }
        }

        string finalVerdict = problems.Count > 0 ? "fail" : (!uncertain ? "pass" : "unknown");
        return new EngineVerdictInput
        {
            RoundId = roundId,
            ActionId = actionId,
            // Recovery requires DNS and STUN acquired in this very round. The engine
            // compares both sample times to the round START, not the last slow probe.
            Timestamp = startNow,
            Ok = finalVerdict == "pass",
            CriticalOk = criticalOk,
            Verdict = finalVerdict,
            Route = route.RouteKind,
            Probes = completedProbes,
            Problems = problems,
            Warnings = warnings,
            Dns = dnsInput,
            WebRtc = stunInput
        };
    }

    private async Task<EngineProbeInput> RunSingleProbeAsync(
        ProbeEndpointConfig p,
        ResolvedRoute route,
        IReadOnlyList<string> required,
        bool blockedNow,
        int baseTimeoutSec,
        DateTimeOffset deadline,
        CancellationToken ct)
    {
        bool isClaudeTrace = p.Name == "claude" && p.Kind == "trace" && p.Url == "https://claude.ai/cdn-cgi/trace";
        bool canProxyRecover = blockedNow && isClaudeTrace && route.RouteKind == "proxy" && route.IsLoopbackHttpProxy;

        int timeout = (isClaudeTrace && _config.Policy.ClaudeTimeoutSec > 0)
            ? Math.Clamp(_config.Policy.ClaudeTimeoutSec, 2, 12)
            : baseTimeoutSec;

        bool followFlag = p.FollowRedirects && !isClaudeTrace;

        // Under system route (no proxy), when hosts is blocked, resolve target via DoH so hosts 0.0.0.0 does not blind recovery check.
        string? resolveHost = null;
        string? resolveIp = null;
        if (blockedNow && !string.IsNullOrEmpty(p.ResolveHost) && route.RouteKind == "system")
        {
            resolveHost = p.ResolveHost;
            var dohIps = await ResolveDohCachedAsync(resolveHost, route, 6, ct);
            if (dohIps.Count > 0) resolveIp = dohIps[0];
        }

        var urls = new List<string> { p.Url };
        if (required.Contains(p.Name, StringComparer.Ordinal) || canProxyRecover)
            urls.Add(p.Url);
        if (_config.ProbeFallbackUrls.TryGetValue(p.Name, out var fb) && !string.IsNullOrEmpty(fb) && !required.Contains(p.Name, StringComparer.Ordinal))
            urls.Add(fb);

        int attempts = 0;
        var timer = System.Diagnostics.Stopwatch.StartNew();
        int? lastExit = null;
        bool isFallback = false;

        foreach (var url in urls)
        {
            attempts++;
            isFallback = !string.Equals(url, p.Url, StringComparison.Ordinal);

            if (isClaudeTrace && attempts > 1 && !canProxyRecover)
            {
                var remBeforeSleep = (deadline - _clock.Now).TotalMilliseconds;
                if (remBeforeSleep <= 1200) break;
                await _clock.DelayAsync(TimeSpan.FromMilliseconds(1100), ct);
            }

            int remainingSec = (int)Math.Floor((deadline - _clock.Now).TotalSeconds);
            if (remainingSec <= 0)
            {
                lastExit = null;
                break;
            }
            int effTimeout = Math.Min(timeout, remainingSec);

            bool useClaudeRecovery = false;
            if (canProxyRecover && attempts == 2)
            {
                // Only use platform.claude.com CONNECT recovery if DoH confirms identical public IPv4 sets for both domains!
                var lookups = await Task.WhenAll(
                    ResolveDohCachedAsync("claude.ai", route, Math.Min(6, effTimeout), ct),
                    ResolveDohCachedAsync("platform.claude.com", route, Math.Min(6, effTimeout), ct));
                var (orig, alt) = (lookups[0], lookups[1]);
                if (orig.Count == 0 || !orig.SequenceEqual(alt, StringComparer.Ordinal))
                    continue;
                useClaudeRecovery = true;
                effTimeout = Math.Min(timeout, (int)Math.Floor((deadline - _clock.Now).TotalSeconds));
                if (effTimeout <= 0) break;
            }

            var req = new HttpProbeRequest(
                Url: url,
                RouteKind: route.RouteKind,
                ProxyUri: route.ProxyUri,
                TimeoutSec: effTimeout,
                FollowRedirects: followFlag && !canProxyRecover,
                ResolveHost: resolveHost,
                ResolveIp: resolveIp,
                ClaudePlatformRecovery: useClaudeRecovery);

            var resp = await _http.SendAsync(req, ct);
            lastExit = resp.CurlCompatibleExitCode;

            if (!resp.Success || string.IsNullOrEmpty(resp.Body))
                continue;

            string ip = string.Empty;
            string loc = string.Empty;

            if (p.Kind == "trace")
            {
                var trace = ParseTraceBody(resp.Body);
                if (isClaudeTrace && (!trace.TryGetValue("h", out var hostField) || hostField != "claude.ai"))
                    continue;
                trace.TryGetValue("ip", out ip!);
                ip ??= string.Empty;
                if (trace.TryGetValue("loc", out var rawLoc) && CountryCodeRegex().IsMatch(rawLoc))
                    loc = rawLoc.ToUpperInvariant();
            }
            else
            {
                var m = RegexIpv4().Match(resp.Body);
                if (m.Success) ip = m.Groups[1].Value;
            }

            if (GuardPolicyConfig.IsPublicIpv4(ip) || GuardPolicyConfig.IsIpv6(ip))
            {
                return new EngineProbeInput
                {
                    Name = p.Name,
                    Ip = ip,
                    Loc = loc,
                    Ok = true,
                    Fallback = isFallback,
                    Recovery = useClaudeRecovery,
                    Attempts = attempts,
                    ElapsedMs = timer.ElapsedMilliseconds,
                    CurlExit = lastExit
                };
            }
        }

        return new EngineProbeInput
        {
            Name = p.Name,
            Ip = string.Empty,
            Loc = string.Empty,
            Ok = false,
            Fallback = isFallback,
            Recovery = false,
            Attempts = attempts,
            ElapsedMs = timer.ElapsedMilliseconds,
            CurlExit = lastExit
        };
    }

    private async Task<IReadOnlyList<string>> ResolveDohCachedAsync(string host, ResolvedRoute route, int timeoutSec, CancellationToken ct)
    {
        var now = _clock.Now;
        string key = $"{route.RouteKind}|{route.ProxyUri}|{host}";
        if (_dohCache.TryGetValue(key, out var cached) && cached.ExpiresAt > now)
            return cached.Ips;

        var ips = await _http.ResolveDohIpv4Async(host, route, timeoutSec, ct);
        var clean = ips.Where(GuardPolicyConfig.IsPublicIpv4).Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList();
        if (clean.Count > 0)
            _dohCache[key] = (clean, now.AddMinutes(10));
        return clean;
    }

    private bool IsSampleDue(DateTimeOffset? ts, bool enabled, string? status, int intervalSec)
    {
        if (!ts.HasValue || !enabled || string.IsNullOrEmpty(status) || status == "unknown")
            return true;
        var age = (_clock.Now - ts.Value).TotalSeconds;
        return age < 0 || age >= intervalSec;
    }

    private bool IsStunDue(EngineWebRtcInput? sample, int intervalSec)
    {
        if (sample is null || !sample.Enabled || string.IsNullOrEmpty(sample.Status))
            return true;
        if (sample.Status == "unknown" && (sample.Note != "stun-mismatch" || _config.Policy.BlockOnMismatch))
            return true;
        var age = (_clock.Now - sample.Timestamp).TotalSeconds;
        return age < 0 || age >= intervalSec;
    }

    private static List<string> DetectExitConflicts(IReadOnlyList<EngineProbeInput> good)
    {
        var list = new List<string>();
        var ips = good.Where(p => !string.IsNullOrEmpty(p.Ip)).Select(p => p.Ip).Distinct(StringComparer.Ordinal).ToList();
        if (ips.Count > 1)
            list.Add("IP_MISMATCH: 出口不一致 " + string.Join(", ", good.Select(p => p.Name)));
        if (ips.Any(GuardPolicyConfig.IsIpv6))
            list.Add("IPV6_EXIT: 观测到 IPv6 出口");
        return list;
    }

    private static List<string> BuildProbeWarnings(IReadOnlyList<EngineProbeInput> probes)
    {
        var w = new List<string>();
        foreach (var p in probes)
        {
            if (!p.Ok) w.Add("PROBE_FAIL: " + p.Name);
            else if (p.Fallback) w.Add("FALLBACK: " + p.Name);
        }
        return w;
    }

    public static Dictionary<string, string> ParseTraceBody(string body)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in body.Split('\n'))
        {
            var line = raw.Trim();
            int eq = line.IndexOf('=');
            if (eq > 0)
            {
                var k = line[..eq].Trim();
                var v = line[(eq + 1)..].Trim();
                map[k] = v;
            }
        }
        return map;
    }
}
