using System.Text;
using IPGuard.Core.IO;
using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.Service.Enforcement;
using IPGuard.Service.Persistence;
using IPGuard.Service.Probes;
using IPGuard.Service.Runtime;
using IPGuard.Service.Security;
using IPGuard.ServiceHost.Adapters;

namespace IPGuard.ServiceHost;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args is ["--remove-owned-firewall"])
            return FirewallRemoval.RunAsync().GetAwaiter().GetResult();
        if (args.Length==2 && args[0]=="--manual")
            return Cutover.ManualAsync(args[1]).GetAwaiter().GetResult();
        if (args.Length==1 && args[0]=="--preflight")
            return new WindowsScmHost(WindowsScmHost.DefaultServiceName,
                (bump,ct) => StartupAndInitializeInsideScmAsync(bump,ct,true)).RunUnderScm() ? 0 : 7;

        bool runService = args.Length == 1 && args[0] == "--run-service";
        if (!runService)
        {
            Console.WriteLine("IP-Guard 3.0 Windows 服务");
            Console.WriteLine("说明：本程序默认启动不执行任何真实网络探测、hosts 写入、进程终止或防火墙操作。");
            Console.WriteLine("生产模式仅允许在管理员保护的固定安装目录 %ProgramFiles%\\IP-Guard-3.0 内，由 Windows SCM 显式 --run-service 启动。");
            return 0;
        }

        // Connect to Windows SCM FIRST. SERVICE_RUNNING is NEVER reported until ALL gates, 2.x exclusion,
        // exclusive lock, and coordinator.InitializeAsync complete cleanly inside ServiceLifecycleRunner!
        var scmHost = new WindowsScmHost(
            WindowsScmHost.DefaultServiceName,
            (bump,ct) => StartupAndInitializeInsideScmAsync(bump,ct,false));

        return scmHost.RunUnderScm() ? 0 : 7;
    }

    private static async Task<ServiceRuntimeSession> StartupAndInitializeInsideScmAsync(
        Action<uint, uint> bumpStartPending,
        CancellationToken ct, bool preflight)
    {
        var programFiles = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        var programData = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var fixedInstallDir = Path.Combine(programFiles, "IP-Guard-3.0");
        var fixedConfigPath = Path.Combine(fixedInstallDir, "config.json");
        var fixedStateDir = Path.Combine(programData, "IP-Guard-3.0", "state");

        bumpStartPending(2, 10_000);

        if (!string.Equals(
                Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\'),
                fixedInstallDir.TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("Install directory mismatch");
        }

        if (SafeFileReader.HasReparsePointInPath(fixedInstallDir) ||
            SafeFileReader.HasReparsePointInPath(fixedConfigPath) ||
            !WindowsHostSecurityInspector.IsAdminOnlyWritableDirectory(fixedInstallDir) ||
            !WindowsHostSecurityInspector.IsAdminOnlyWritableFile(fixedConfigPath))
        {
            throw new UnauthorizedAccessException("Protected install/config ACL or reparse validation failed");
        }

        var (config, cfgErr) = GuardServiceConfig.LoadFromProtectedFile(fixedConfigPath, requireProductionFlags: true);
        if (config is null)
            throw new InvalidDataException($"Protected config invalid: {cfgErr}");

        if (!string.Equals(Path.GetFullPath(config.StateDirectory).TrimEnd('\\'), fixedStateDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("State directory must match fixed protected ProgramData\\IP-Guard-3.0\\state");

        bumpStartPending(3, 10_000);

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException("Service account mismatch");
        var securityInspector = new WindowsHostSecurityInspector(scmHandshakeConfirmed: true);
        if (preflight) return Cutover.Preflight(config, securityInspector, fixedConfigPath);
        var legacyDetector = new WindowsLegacyConflictDetector();
        var gate = ProductionSafetyGate.Evaluate(
            explicitRunServiceFlag: true,
            config: config,
            installDirectory: AppContext.BaseDirectory,
            configPath: fixedConfigPath,
            securityInspector: securityInspector,
            legacyDetector: legacyDetector);

        if (!gate.Allowed)
            throw new UnauthorizedAccessException("ProductionSafetyGate denied: " + string.Join("; ", gate.Denials));

        bumpStartPending(4, 10_000);

        var lockPort = new WindowsExclusiveLockPort();
        var lockKey = FirewallSyncEngine.ComputeV3RuleKey(fixedInstallDir);
        var heldLock = lockPort.TryAcquire($"Global\\IPGuard3-Controller-{lockKey}")
            ?? throw new InvalidOperationException("Duplicate controller instance");

        WindowsAdminNamedPipeControl? manualPipe = null;
        try
        {
            var clock = new IPGuard.Service.Ports.SystemClock();
            var proxyResolver = new WindowsProxyPolicyResolver();
            var httpTransport = new WindowsHttpProbeTransport();
            var geoClient = new WindowsGeoLookupClient(httpTransport, clock);
            var dnsClient = new WindowsDnsLeakProbeClient(config, httpTransport, geoClient, clock);
            var stunClient = new WindowsStunProbeClient(config, clock);
            var hostsPort = new WindowsHostsFilePort(fixedStateDir);
            var procTerminator = new WindowsProcessTerminator(config.TargetUserSid);
            var fwPort = new WindowsFirewallPlatformPort();
            var netFp = new WindowsNetworkFingerprintProvider(proxyResolver);

            var engine = new GuardRuleEngine(config.Policy);
            var store = new GuardStateStore(fixedStateDir, config.Policy.WebRtcEnabled);
            var probeOrchestrator = new ProbeOrchestrator(config, clock, proxyResolver, httpTransport, geoClient, dnsClient, stunClient);
            var enforcement = new EnforcementManager(config, hostsPort, procTerminator, store, engine);

            GuardCoordinator? coordRef = null;
            manualPipe = new WindowsAdminNamedPipeControl(
                $"IPGuard3-AdminControl-{lockKey}",
                config.TargetUserSid,
                () => coordRef?.ControlGeneration ?? 1);

            var coordinator = new GuardCoordinator(
                config, clock, engine, store, probeOrchestrator, enforcement, fwPort, netFp, manualPipe,
                runtimeModeLabel: "production-service",
                runtimeLegacyDetector: legacyDetector);
            coordRef = coordinator;

            bumpStartPending(5, 10_000);
            await coordinator.InitializeAsync(ct);

            return new ServiceRuntimeSession(
                RunLoopAsync: async token => {
                    await coordinator.RunLoopAsync(token);
                    if (coordinator.IsLegacyConflictHalted && coordinator.State.EnforcementError=="LEGACY_V2_UNKNOWN_RUNTIME")
                        throw new InvalidOperationException("Legacy check unavailable");
                },
                OwnedResources: new IDisposable[] { heldLock, manualPipe });
        }
        catch
        {
            try { manualPipe?.Dispose(); } catch { }
            try { heldLock.Dispose(); } catch { }
            throw;
        }
    }
}
