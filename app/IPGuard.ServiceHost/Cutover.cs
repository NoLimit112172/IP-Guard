using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;
using IPGuard.Service.Probes;
using IPGuard.Service.Runtime;
using IPGuard.Service.Security;
using IPGuard.ServiceHost.Adapters;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;

namespace IPGuard.ServiceHost;
internal static class Cutover
{
    public static async Task<int> ManualAsync(string action)
    {
        if (action is not ("block" or "unblock")) return 2;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 5;
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "IP-Guard-3.0");
            var key = FirewallSyncEngine.ComputeV3RuleKey(root);
            // Identification is sufficient for caller validation. Never let a pipe server act as this elevated user.
            using var pipe = new NamedPipeClientStream(".", "IPGuard3-AdminControl-" + key, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await pipe.ConnectAsync(3000,timeout.Token);
            await pipe.WriteAsync(Encoding.ASCII.GetBytes(action.ToUpperInvariant()+"\n"), timeout.Token);
            var buf = new byte[128];
            int n = await pipe.ReadAsync(buf, timeout.Token);
            return Encoding.ASCII.GetString(buf,0,n) == "OK\n" ? 0 : 3;
        }
        catch { return 4; }
    }

    // SCM exercises the same LocalSystem adapters and the same production policy.
    // No coordinator, hosts writer, process terminator, pipe server or firewall sync is started here.
    public static ServiceRuntimeSession Preflight(GuardServiceConfig config, WindowsHostSecurityInspector inspector, string configPath)
    {
        var sec = inspector.Inspect(config, AppContext.BaseDirectory, configPath);
        if (!sec.IsInvokedByScm || !sec.IsElevatedAdministrator || !sec.InstallDirUnderProgramFiles ||
            sec.InstallDirHasReparsePoint || !sec.InstallDirAdminProtectedAcl || sec.ConfigFileHasReparsePoint ||
            !sec.ConfigFileAdminProtectedAcl || sec.StateDirHasReparsePoint || !sec.ExecutableAdminProtectedAcl ||
            !sec.StateDirAdminProtectedAcl || !sec.StateContentsAdminProtectedAcl || !sec.ParentDirsAdminProtectedAcl ||
            !Directory.Exists(config.StateDirectory) ||
            !string.Equals(Path.TrimEndingDirectorySeparator(config.ProtectedInstallDirectory),
                Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Preflight protection invalid");

        return new ServiceRuntimeSession(async token => {
            var path = Path.Combine(config.StateDirectory, "preflight.txt");
            void Record(string value)
            {
                var tmp = path + ".tmp";
                File.WriteAllText(tmp, value, new UTF8Encoding(false));
                File.Move(tmp, path, overwrite: true);
            }
            string stage = "proxy";
            try
            {
                Record("checking");
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
                stop.CancelAfter(TimeSpan.FromSeconds(75));
                var ct = stop.Token;
                var clock = new SystemClock();
                var proxy = new WindowsProxyPolicyResolver();
                var route = proxy.Resolve(config);
                var user = proxy.Resolve(new GuardServiceConfig { RoutePolicy = NetworkRoutePolicy.TargetUserProxy, TargetUserSid = config.TargetUserSid });
                if (!route.Valid || !route.IsLoopbackHttpProxy || !user.Valid || user.ProxyUri != route.ProxyUri)
                    throw new InvalidOperationException();
                stage = "hosts";
                var h = HostsManagedFileEngine.InspectBytes(File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "drivers","etc","hosts")));
                if (h.LegacyV2MarkerPresent || h.ManagedSectionPresent || h.IncompleteManagedMarker)
                    throw new InvalidOperationException();
                stage = "legacy";
                if (new WindowsLegacyConflictDetector().Detect(config).Status != LegacyConflictStatus.Clear)
                    throw new InvalidOperationException();
                stage = "firewall";
                var fw = new WindowsFirewallPlatformPort();
                var p = fw.ListClaudePackagesAsync(config.TargetUserSid,ct);
                var f = fw.CheckFirewallProfilesAsync(ct);
                var a = fw.GetActiveRulesAsync(ct);
                await Task.WhenAll(p,f,a);
                var audit = FirewallSyncEngine.AuditActiveRules(p.Result,config.TargetUserSid,f.Result.AllProfilesEnabled,f.Result.Readable,a.Result,clock.Now);
                stage = $"firewall-{p.Result.Count}-{a.Result.Count}-{f.Result.Readable}-{f.Result.AllProfilesEnabled}-{audit.Status}-{audit.Ipv4}-{audit.Ipv6}-{audit.Udp}";
                // Fresh installs have no v3 rules yet. Require a single trusted package
                // and all three enabled profiles before deferring only missing coverage.
                var app = FirewallSyncEngine.DiscoverSingleTrustedClaude(p.Result,config.TargetUserSid);
                bool pending = audit.Status == "missing" && config.AutoFirewallSyncEnabled &&
                    config.AutoFirewallUdpRuleEnabled && config.RoutePolicy == NetworkRoutePolicy.ExplicitLoopbackProxy;
                if (!app.Found || app.RejectionReason is not null || !f.Result.Readable ||
                    !f.Result.AllProfilesEnabled || (audit.Status != "ok" && !pending))
                    throw new InvalidOperationException();
                stage = "round";
                var http = new WindowsHttpProbeTransport();
                var geo = new WindowsGeoLookupClient(http,clock);
                var probes = new ProbeOrchestrator(config,clock,proxy,http,geo,new WindowsDnsLeakProbeClient(config,http,geo,clock),new WindowsStunProbeClient(config,clock));
                var state = new EngineState();
                var round = await probes.ExecuteRoundAsync(state,state.ActionId,true,_ => Task.FromResult(audit),new ProbeCheckpointStore(),ct);
                var decision = new GuardRuleEngine(config.Policy).EvaluateRound(state,round,clock.Now);
                var count = round.Probes.Count(x => x.Ok);
                stage = $"round-{round.Verdict}-{count}-{round.Dns?.Status}-{round.WebRtc?.Status}-" +
                    string.Join(",",round.Warnings.Concat(round.Problems).Select(s=>s.Split(':')[0]).Where(s=>s.All(c=>c=='_' || char.IsAsciiLetterUpper(c))));
                // STUN cannot prove a verified deny until firewall sync has finished.
                // The preflight gate reports this explicitly; it never writes a healthy
                // production state and never changes the production recovery policy.
                var ips = round.Probes.Where(x => x.Ok).Select(x => x.Ip).Distinct().ToArray();
                bool optionalStunUnknown = config.Policy.WebRtcEnabled && round.WebRtc?.Status == "unknown" &&
                    round.Verdict == "unknown" && round.Warnings.Any(w => w.StartsWith("STUN_UNKNOWN:", StringComparison.Ordinal));
                if ((!optionalStunUnknown && (!round.Ok || !state.LastVerdictOk)) ||
                    round.Dns is not { Enabled: true, Status: "ok", HasServers: true, HasBad: false } ||
                    round.Problems.Count != 0 || ips.Length != 1 || !GuardPolicyConfig.IsPublicIpv4(ips[0]) ||
                    !round.CriticalOk || round.Route!="proxy" || state.Blocked || decision!=GuardDecision.Hold ||
                    !round.Probes.Any(x => x.Name=="claude" && x.Ok && !x.Fallback) ||
                    !round.Probes.Any(x => x.Name=="openai" && x.Ok && !x.Fallback))
                    throw new InvalidOperationException();
                var stun = config.Policy.WebRtcEnabled ? round.WebRtc?.Status ?? "unknown" : "disabled";
                Record($"pass {count} ok {stun} firewall={(pending ? "pending" : "ok")}");
            }
            catch (Exception e) { Record($"failed {stage} {e.GetType().Name}"); }
            await Task.Delay(Timeout.Infinite, token);
        }, Array.Empty<IDisposable>());
    }
}