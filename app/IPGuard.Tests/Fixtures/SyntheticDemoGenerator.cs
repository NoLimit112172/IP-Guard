using System.Globalization;
using IPGuard.Core.Models;

namespace IPGuard.Core.Services;

/// <summary>
/// Produces a rich, deterministic, 100% synthetic demonstration dataset using RFC 5737 documentation IPs.
/// Never reads real files or mixes into real read-only mode.
/// </summary>
public static class SyntheticDemoGenerator
{
    private const string DemoExitIp = "203.0.113.42";

    public static GuardSnapshot CreateDemoSnapshot(DateTimeOffset? nowOverride = null, bool forDocumentation = false)
    {
        var now = nowOverride ?? DateTimeOffset.Now;
        var inv = CultureInfo.InvariantCulture;

        // Build deterministic 7-day synthetic round history (hourly for days -7..-1, every 15 min for last 24h)
        var rounds = new List<RoundRecord>();
        var rng = new Random(20260319); // deterministic seed for consistent screenshots & tests

        // 7d..24h ago (every 60 min)
        for (int h = 168; h > 24; h--)
        {
            var ts = now.AddHours(-h);
            bool claudeGlitch = (h == 118 || h == 71);
            bool allDown = (h == 95 || h == 94);
            rounds.Add(MakeSyntheticRound(ts, rng, claudeGlitch, allDown, blocked: h == 94, fallbackOpenAi: h % 29 == 0));
        }

        // Last 24h (every 15 min -> 96 rounds)
        for (int i = 96; i >= 0; i--)
        {
            var ts = now.AddMinutes(-i * 15);
            // Include realistic events:
            // - Around 8h ago (i=33, 32): brief all-down outage triggering availability block, recovered at i=30
            // - Around 3h ago (i=12): single Claude jitter with retry (no block)
            // - Around 5h ago (i=20): OpenAI fallback hit
            bool allDown = (i == 33 || i == 32);
            bool blocked = (i == 32 || i == 31);
            bool claudeGlitch = (i == 12);
            bool fallbackOpenAi = (i == 20 || i == 54);
            rounds.Add(MakeSyntheticRound(ts, rng, claudeGlitch, allDown, blocked, fallbackOpenAi));
        }

        // Build matching synthetic guard.log lines for 7d & 24h incidents
        string Fmt(DateTimeOffset dto) => dto.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", inv);

        var logLines = new List<string>
        {
            // 4 days ago: resolved availability block
            $"{Fmt(now.AddHours(-95))} [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 CLAUDE_RETRY,TUNNEL_DOWN claudeMiss=1",
            $"{Fmt(now.AddHours(-94).AddMinutes(-14))} [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 TUNNEL_DOWN claudeMiss=2",
            $"{Fmt(now.AddHours(-94).AddMinutes(-14).AddSeconds(2))} [ERROR] BLOCK: auto TUNNEL_DOWN",
            $"{Fmt(now.AddHours(-94).AddMinutes(-10))} [INFO] UNBLOCK: auto",

            // 2 days ago: manual drill block & clear
            $"{Fmt(now.AddHours(-46))} [ERROR] BLOCK: manual MANUAL",
            $"{Fmt(now.AddHours(-45).AddMinutes(-48))} [INFO] UNBLOCK: manual",

            // 19 hours ago: network wake event
            $"{Fmt(now.AddHours(-19))} [WARN] 网络发生变化或系统唤醒，丢弃旧采样并复检",
            $"{Fmt(now.AddHours(-18).AddMinutes(-59))} [INFO] CHECK unknown paths=proxy probes=4/4 okStreak=0 DNS_UNKNOWN",

            // 8 hours ago: 2-round outage -> auto block -> recovery
            $"{Fmt(now.AddHours(-8).AddMinutes(-15))} [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 CLAUDE_RETRY,TUNNEL_DOWN claudeMiss=1",
            $"{Fmt(now.AddHours(-8).AddMinutes(-14))} [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 TUNNEL_DOWN claudeMiss=2",
            $"{Fmt(now.AddHours(-8).AddMinutes(-14).AddSeconds(1))} [ERROR] BLOCK: auto TUNNEL_DOWN",
            $"{Fmt(now.AddHours(-8).AddMinutes(-12))} [INFO] CHECK fail paths=proxy probes=0/4 okStreak=0 TUNNEL_DOWN",
            $"{Fmt(now.AddHours(-8).AddMinutes(-10))} [INFO] UNBLOCK: auto",

            // 5 hours ago: OpenAI fallback (still pass)
            $"{Fmt(now.AddHours(-5))} [INFO] CHECK pass paths=proxy probes=4/4 okStreak=0 FALLBACK",

            // 3 hours ago: isolated Claude single-round miss (recovered on 12s retry, no block)
            $"{Fmt(now.AddHours(-3))} [INFO] CHECK unknown paths=proxy probes=3/4 okStreak=0 COVERAGE,CLAUDE_RETRY claudeMiss=1 tries=2 elapsedMs=10240 curlExit=28",
            $"{Fmt(now.AddHours(-3).AddSeconds(15))} [INFO] CHECK pass paths=proxy probes=4/4 okStreak=0 "
        };

        var latestTs = now.AddSeconds(-18);
        var dnsTs = now.AddSeconds(-62);
        var stunTs = now.AddSeconds(-110);
        var fwTs = now.AddSeconds(-95);

        var state = new GuardStateRecord
        {
            Version = forDocumentation ? "3.0" : "2.0",
            Blocked = false,
            Manual = false,
            OkStreak = 0,
            FailStreak = 0,
            RecoveryGoal = 0,
            LastCheck = latestTs,
            LastAttempt = latestTs,
            LastComplete = latestTs,
            LastVerified = latestTs,
            LastVerdictOk = true,
            CriticalOk = true,
            Verdict = "pass",
            Route = "proxy",
            Enforcement = "clear",
            Probes = new[]
            {
                new ProbeSample { Name = "cloudflare", Ip = DemoExitIp, Loc = forDocumentation ? "" : "DE", Ok = true, Path = "proxy", Fallback = false, Attempts = 1, ElapsedMs = 412, CurlExit = 0 },
                new ProbeSample { Name = "claude", Ip = DemoExitIp, Loc = forDocumentation ? "" : "DE", Ok = true, Path = "proxy", Fallback = false, Attempts = 1, ElapsedMs = 684, CurlExit = 0 },
                new ProbeSample { Name = "openai", Ip = DemoExitIp, Loc = forDocumentation ? "" : "DE", Ok = true, Path = "proxy", Fallback = false, Attempts = 1, ElapsedMs = 538, CurlExit = 0 },
                new ProbeSample { Name = "cn", Ip = DemoExitIp, Loc = "", Ok = true, Path = "proxy", Fallback = false, Attempts = 1, ElapsedMs = 826, CurlExit = 0 }
            },
            Dns = new DnsSample
            {
                Timestamp = dnsTs,
                Enabled = true,
                Status = "ok",
                ServerCount = 6,
                BadCount = 0,
                GeoMissing = 0,
                Note = "all-resolvers-verified",
                Servers = forDocumentation ? new[] { "verified" } : new[] { "198.51.100.11", "198.51.100.12", "198.51.100.13", "198.51.100.14", "198.51.100.15", "198.51.100.16" }
            },
            WebRtc = new WebRtcSample
            {
                Timestamp = stunTs,
                Enabled = true,
                Status = "blocked",
                Ip = string.Empty,
                Note = forDocumentation ? "UDP 已核实阻断" : "clash-reject",
                RejectVerified = true,
                FirewallVerified = true
            },
            FileStatus = DataFileStatus.Ok
        };

        var heartbeat = new HeartbeatRecord
        {
            Timestamp = now.AddSeconds(-2),
            // Documentation never supplies a service start time. This also prevents live policy reads.
            StartedAt = forDocumentation ? null : now.AddDays(-3).AddHours(-4),
            Pid = 18420,
            Version = forDocumentation ? "3.0.0" : "2.3.1-demo",
            Mode = forDocumentation ? "production-service" : string.Empty,
            FileStatus = DataFileStatus.Ok
        };

        var firewall = new FirewallAuditRecord
        {
            Status = "ok",
            Version = forDocumentation ? "19.x" : "1.2.482.0",
            Note = "当前路径匹配 IPv4、IPv6 和 UDP 规则",
            Ipv4 = true,
            Ipv6 = true,
            Udp = true,
            Timestamp = fwTs,
            FileStatus = DataFileStatus.Ok
        };

        var stats24h = GuardAnalyticsEngine.AnalyzeWindow(logLines, false, rounds, false, now, TimeSpan.FromHours(24), "近 24 小时");
        var stats7d = GuardAnalyticsEngine.AnalyzeWindow(logLines, false, rounds, false, now, TimeSpan.FromDays(7), "近 7 天");

        var notices = new List<string>
        {
            "当前为合成演示数据，仅用于界面与交互体验，不代表本机真实出口或守护状态。"
        };

        return GuardStateLoader.AssembleSnapshot(
            now,
            forDocumentation ? DataSourceMode.ProductionService : DataSourceMode.RealManual,
            string.Empty,
            forDocumentation ? "本机守护" : "合成演示数据",
            state, heartbeat, firewall,
            rounds, DataFileStatus.Ok, false,
            DataFileStatus.Ok, false,
            stats24h, stats7d, forDocumentation ? new List<string>() : notices);
    }

    private static RoundRecord MakeSyntheticRound(
        DateTimeOffset ts,
        Random rng,
        bool claudeGlitch,
        bool allDown,
        bool blocked,
        bool fallbackOpenAi)
    {
        // Subtle wave + jitter for natural-looking trend chart
        double wave = Math.Sin(ts.ToUnixTimeSeconds() / 3600.0) * 65.0;

        int cfMs = Math.Max(180, (int)(390 + wave * 0.6 + rng.Next(-45, 75)));
        int claudeMs = Math.Max(260, (int)(640 + wave + rng.Next(-70, 130)));
        int openaiMs = Math.Max(220, (int)(510 + wave * 0.8 + rng.Next(-55, 95)));
        int cnMs = Math.Max(340, (int)(810 + wave * 1.1 + rng.Next(-85, 160)));

        var probes = new List<RoundProbeMetric>();
        var codes = new List<string>();
        string verdict = "pass";
        string action = "hold";

        if (allDown)
        {
            verdict = "fail";
            action = blocked ? "block" : "hold";
            codes.Add("TUNNEL_DOWN");
            if (!blocked) codes.Add("CLAUDE_RETRY");
            probes.Add(new RoundProbeMetric { Name = "cloudflare", Ok = false, Fallback = false, Attempts = 1, ElapsedMs = 7020, CurlExit = 7 });
            probes.Add(new RoundProbeMetric { Name = "claude", Ok = false, Fallback = false, Attempts = 2, ElapsedMs = 11200, CurlExit = 28 });
            probes.Add(new RoundProbeMetric { Name = "openai", Ok = false, Fallback = false, Attempts = 2, ElapsedMs = 7540, CurlExit = 35 });
            probes.Add(new RoundProbeMetric { Name = "cn", Ok = false, Fallback = false, Attempts = 2, ElapsedMs = 7890, CurlExit = 7 });
        }
        else if (claudeGlitch)
        {
            verdict = "unknown";
            codes.Add("COVERAGE");
            codes.Add("CLAUDE_RETRY");
            probes.Add(new RoundProbeMetric { Name = "cloudflare", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = cfMs, CurlExit = 0 });
            probes.Add(new RoundProbeMetric { Name = "claude", Ok = false, Fallback = false, Attempts = 2, ElapsedMs = 10240, CurlExit = 28 });
            probes.Add(new RoundProbeMetric { Name = "openai", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = openaiMs, CurlExit = 0 });
            probes.Add(new RoundProbeMetric { Name = "cn", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = cnMs, CurlExit = 0 });
        }
        else
        {
            if (fallbackOpenAi) codes.Add("FALLBACK");
            probes.Add(new RoundProbeMetric { Name = "cloudflare", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = cfMs, CurlExit = 0 });
            probes.Add(new RoundProbeMetric { Name = "claude", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = claudeMs, CurlExit = 0 });
            probes.Add(new RoundProbeMetric { Name = "openai", Ok = true, Fallback = fallbackOpenAi, Attempts = fallbackOpenAi ? 2 : 1, ElapsedMs = fallbackOpenAi ? openaiMs + 320 : openaiMs, CurlExit = 0 });
            probes.Add(new RoundProbeMetric { Name = "cn", Ok = true, Fallback = false, Attempts = 1, ElapsedMs = cnMs, CurlExit = 0 });
        }

        return new RoundRecord
        {
            SchemaVersion = 1,
            Timestamp = ts,
            Verdict = verdict,
            Route = "proxy",
            Blocked = blocked,
            Action = action,
            Dns = "ok",
            Stun = "blocked",
            Codes = codes,
            Probes = probes
        };
    }
}
