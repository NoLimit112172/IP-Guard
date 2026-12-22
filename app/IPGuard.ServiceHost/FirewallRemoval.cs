using System.Security.Principal;
using IPGuard.Core.IO;
using IPGuard.Core.Models;
using IPGuard.Core.Services;
using IPGuard.Engine;
using IPGuard.Service.Configuration;
using IPGuard.ServiceHost.Adapters;

namespace IPGuard.ServiceHost;

// For the local uninstaller only. Keep the registered, stopped service and protected
// configuration until this call returns. No user-supplied rule names, directories or scripts.
internal static class FirewallRemoval
{
    private const int Denied = 5, Busy = 6, Failed = 7;
    private const string CheckStopped = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='IPGuard3Service'"
$exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IP-Guard-3.0\IPGuard.ServiceHost.exe'
if ($svc -and $svc.State -eq 'Stopped' -and $svc.ProcessId -eq 0 -and
    $svc.StartName -in 'LocalSystem','NT AUTHORITY\SYSTEM' -and
    $svc.PathName -in ('"'+$exe+'" --run-service'),('"'+$exe+'" --preflight')) { 'stopped' }
""";

    public static async Task<int> RunAsync()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) return Denied;

            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var root = Path.Combine(programFiles, "IP-Guard-3.0");
            var configPath = Path.Combine(root, "config.json");
            var expectedState = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IP-Guard-3.0", "state");
            var expectedExe = Path.Combine(root, "IPGuard.ServiceHost.exe");
            if (!string.Equals(Environment.ProcessPath, expectedExe, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), root, StringComparison.OrdinalIgnoreCase) ||
                SafeFileReader.HasReparsePointInPath(configPath) ||
                !WindowsHostSecurityInspector.IsAdminOnlyWritableDirectory(root) ||
                !WindowsHostSecurityInspector.IsAdminOnlyWritableFile(configPath))
                return Denied;

            var (config, _) = GuardServiceConfig.LoadFromProtectedFile(configPath, requireProductionFlags: true);
            if (config == null || !string.Equals(config.ProtectedInstallDirectory, root, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(config.StateDirectory, expectedState, StringComparison.OrdinalIgnoreCase) ||
                !Directory.Exists(expectedState) || id.User?.Value != config.TargetUserSid)
                return Denied;

            var sec = new WindowsHostSecurityInspector(scmHandshakeConfirmed: false).Inspect(config, root, configPath);
            if (!sec.IsElevatedAdministrator || !sec.InstallDirUnderProgramFiles || sec.InstallDirHasReparsePoint ||
                !sec.InstallDirAdminProtectedAcl || sec.ConfigFileHasReparsePoint || !sec.ConfigFileAdminProtectedAcl ||
                sec.StateDirHasReparsePoint || !sec.ExecutableAdminProtectedAcl || !sec.StateDirAdminProtectedAcl ||
                !sec.StateContentsAdminProtectedAcl || !sec.ParentDirsAdminProtectedAcl) return Denied;

            var key = FirewallSyncEngine.ComputeV3RuleKey(root);
            using var held = new WindowsExclusiveLockPort().TryAcquire($@"Global\IPGuard3-Controller-{key}");
            if (held is null) return Busy;
            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(120));
            var ct = cancel.Token;
            var stopped = await WindowsPowerShellRunner.RunFixedScriptAsync(CheckStopped, "{}", TimeSpan.FromSeconds(12), ct);
            if (stopped.Trim() != "stopped") return Busy;

            var managed = HostsManagedFileEngine.InspectBytes(File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts")));
            if (managed.ManagedSectionPresent || managed.IncompleteManagedMarker ||
                managed.DuplicateManagedSection || managed.ModifiedManagedSection) return Busy;
            var state = GuardStateLoader.ReadStateFile(expectedState);
            if (state.FileStatus != DataFileStatus.Missing &&
                (state.FileStatus != DataFileStatus.Ok || state.Blocked != false || state.PendingClear || state.Enforcement != "clear"))
                return Busy;

            var appsRoot = Path.Combine(programFiles, "WindowsApps");
            var fw = new WindowsFirewallPlatformPort();
            var current = await fw.GetPersistentRulesAsync(ct);
            var owned = current.Where(r => !r.IsActiveStore &&
                FirewallSyncEngine.IsExactOwnedUnmodifiedV3Rule(r, key, appsRoot, out _)).ToArray();
            if (owned.Length == 0) return 0;
            foreach (var rule in owned)
            {
                if (current.Count(r => string.Equals(r.Name, rule.Name, StringComparison.OrdinalIgnoreCase)) != 1)
                    return Failed;
                // The adapter reconstructs the exact specification, then re-reads and
                // verifies metadata and all filters within the removal command.
                await fw.RemovePersistentRuleAsync(rule.Name, ct);
            }
            var after = await fw.GetPersistentRulesAsync(ct);
            return after.Any(r => FirewallSyncEngine.IsExactOwnedUnmodifiedV3Rule(r, key, appsRoot, out _)) ? Failed : 0;
        }
        catch { return Failed; }
    }
}