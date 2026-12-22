using IPGuard.Service.Security;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using IPGuard.Core.IO;
using IPGuard.Engine;
using IPGuard.Service.Adapters;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.ServiceHost.Adapters;

/// <summary>
/// Production Windows host security inspector using AdapterDataParsers.EvaluateStrictAdminAcl
/// (pure write-rights bitmask excluding Read bits, allowing TrustedInstaller on system parents and
/// non-inherited sibling-create on C:\ProgramData root).
/// SCM handshake truth is passed explicitly from WindowsScmHost (never guessed from Environment.UserInteractive!).
/// </summary>
public sealed class WindowsHostSecurityInspector : IHostSecurityInspector
{
    private readonly bool _scmHandshakeConfirmed;

    public WindowsHostSecurityInspector(bool scmHandshakeConfirmed)
    {
        _scmHandshakeConfirmed = scmHandshakeConfirmed;
    }

    public HostSecuritySnapshot Inspect(GuardServiceConfig config, string installDirectory, string configPath)
    {
        var fullInstall = Path.GetFullPath(installDirectory);
        var fullConfig = Path.GetFullPath(configPath);
        var fullState = Path.GetFullPath(config.StateDirectory);
        var programFiles = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        var exePath = Environment.ProcessPath ?? Path.Combine(fullInstall, "IPGuard.ServiceHost.exe");

        bool underProgramFiles = fullInstall.StartsWith(programFiles + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        bool isAdmin;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator) || identity.IsSystem;
        }
        catch { isAdmin = false; }

        return new HostSecuritySnapshot(
            IsInvokedByScm: _scmHandshakeConfirmed,
            IsElevatedAdministrator: isAdmin,
            InstallDirUnderProgramFiles: underProgramFiles,
            InstallDirHasReparsePoint: SafeFileReader.HasReparsePointInPath(fullInstall) || SafeFileReader.HasReparsePointInPath(exePath),
            InstallDirAdminProtectedAcl: IsAdminOnlyWritableDirectory(fullInstall),
            ConfigFileHasReparsePoint: SafeFileReader.HasReparsePointInPath(fullConfig),
            ConfigFileAdminProtectedAcl: IsAdminOnlyWritableFile(fullConfig),
            StateDirHasReparsePoint: SafeFileReader.HasReparsePointInPath(fullState),
            ActualInstallDirectory: fullInstall,
            ActualConfigPath: fullConfig,
            ExecutableAdminProtectedAcl: IsAdminOnlyWritableFile(exePath),
            ParentDirsAdminProtectedAcl: AreAllParentDirsAdminProtected(fullInstall) && AreAllParentDirsAdminProtected(fullConfig) && AreAllParentDirsAdminProtected(fullState),
            StateDirAdminProtectedAcl: !Directory.Exists(fullState) || IsAdminOnlyWritableDirectory(fullState),
            StateContentsAdminProtectedAcl: AreStateContentsSafeAndProtected(fullState));
    }

    public static bool IsAdminOnlyWritableDirectory(string path, bool isProgramDataRootParent = false, bool systemAncestor = false)
    {
        try
        {
            if (!Directory.Exists(path)) return false;
            var sec = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            return EvaluateSystemSecurity(sec, isProgramDataRootParent, systemAncestor);
        }
        catch { return false; }
    }

    public static bool IsAdminOnlyWritableFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var sec = new FileInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            return EvaluateSystemSecurity(sec, isProgramDataRootParent: false);
        }
        catch { return false; }
    }

    private static bool EvaluateSystemSecurity(FileSystemSecurity sec, bool isProgramDataRootParent, bool systemAncestor = false)
    {
        var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null) return false;

        var dtos = new List<AdapterDataParsers.AclRuleDto>();
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.IdentityReference is not SecurityIdentifier sid) return false;
            // Inherit-only ACEs never apply to this object. Descendants are checked individually.
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            // Existing protected subtrees cannot be replaced by an ACE that grants only
            // create/write-attributes on ProgramData or the volume root. Never allow
            // DELETE_CHILD, DELETE, WRITE_DAC or WRITE_OWNER on any ancestor.
            if (systemAncestor && rule.AccessControlType == AccessControlType.Allow &&
                (((uint)rule.FileSystemRights & AdapterDataParsers.PureWriteRightsMask) &
                  ~(uint)FileSystemRights.Write) == 0) continue;
            dtos.Add(new AdapterDataParsers.AclRuleDto(
                sid.Value,
                rule.AccessControlType == AccessControlType.Allow,
                (uint)rule.FileSystemRights,
                rule.InheritanceFlags != InheritanceFlags.None));
        }

        return AdapterDataParsers.EvaluateStrictAdminAcl(owner.Value, dtos, isProgramDataRootParent);
    }

    private static bool AreAllParentDirsAdminProtected(string fullPath)
    {
        try
        {
            var root = Path.GetPathRoot(fullPath)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) ?? string.Empty;
            var programData = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            var cur = Path.GetDirectoryName(fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, StringComparison.OrdinalIgnoreCase))
            {
                if (Directory.Exists(cur))
                {
                    if ((File.GetAttributes(cur) & FileAttributes.ReparsePoint) != 0)
                        return false;

                    bool isProgramDataRoot = string.Equals(cur, programData, StringComparison.OrdinalIgnoreCase);
                    bool volumeRoot = string.Equals(cur.TrimEnd(Path.DirectorySeparatorChar), root, StringComparison.OrdinalIgnoreCase);
                    if (!IsAdminOnlyWritableDirectory(cur, isProgramDataRoot, isProgramDataRoot || volumeRoot))
                        return false;
                }
                var next = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(next) || string.Equals(next, cur, StringComparison.OrdinalIgnoreCase))
                    break;
                cur = next;
            }
            return true;
        }
        catch { return false; }
    }

    private static bool AreStateContentsSafeAndProtected(string stateDir)
    {
        try
        {
            if (!Directory.Exists(stateDir)) return true;
            foreach (var entry in Directory.EnumerateFileSystemEntries(stateDir))
            {
                if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                    return false;
                if (File.Exists(entry) && !IsAdminOnlyWritableFile(entry))
                    return false;
                if (Directory.Exists(entry) && !IsAdminOnlyWritableDirectory(entry))
                    return false;
            }
            return true;
        }
        catch { return false; }
    }
}

/// <summary>
/// Strictly detects any active or residual IP-Guard 2.x guard task (including exact IP-Guard-Claude-Firewall-Sync),
/// running legacy guard.ps1/firewall-sync.ps1 processes even if tasks were deleted, 2.x hosts markers, and 2.x firewall rules.
/// Fail-closed: returns Unknown if any check cannot complete cleanly.
/// </summary>
public sealed class WindowsLegacyConflictDetector : ILegacyConflictDetector
{
    public static readonly IReadOnlyList<string> KnownLegacyTaskNames = new[]
    {
        "IP-Guard-Claude-OpenAI",
        "IP-Guard-Claude-Firewall",
        "IP-Guard-Claude-Firewall-Sync"
    };

    // An installed deny rule alone is not a writer. On a migrated system, verify
    // both task enablement AND live processes, including manually started scripts.
    private const string CheckMigratedControllers = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$s = New-Object -ComObject Schedule.Service
$s.Connect()
$folder = $s.GetFolder('\')
$count = 0
foreach ($task in $folder.GetTasks(1)) {
  if ($task.Name -in @('IP-Guard-Claude-OpenAI','IP-Guard-Claude-Firewall-Sync','IP-Guard-Claude-Firewall')) {
    if ($task.Enabled -or $task.GetInstances(0).Count -gt 0) { $count++ }
  }
}
$ps = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" | Where-Object {
    $_.CommandLine -match '(?i)(?:^|[\\/\s"])(?:guard|firewall-sync)\.ps1(?:$|[\s"])'
})
ConvertTo-Json -InputObject (@{legacyProcCount=$ps.Count;activeTaskCount=$count}) -Compress
""";

    public LegacyConflictReport Detect(GuardServiceConfig config)
    {
        var findings = new List<string>();
        try
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var tasksDir = Path.Combine(winDir, "System32", "Tasks");
            foreach (var legacyTask in KnownLegacyTaskNames)
            {
                if (!config.RetainLegacyDenyRules && File.Exists(Path.Combine(tasksDir, legacyTask)))
                    findings.Add($"发现旧版计划任务：{legacyTask}");
            }

            // Single lightweight read-only check for legacy 2.x processes AND targeted IPGuard-Desktop-* rules only!
            var legacyJson = WindowsPowerShellRunner.RunFixedScriptAsync(
                config.RetainLegacyDenyRules ? CheckMigratedControllers : WindowsPowerShellRunner.ScriptDetectLegacyConflicts,
                "{}",
                TimeSpan.FromSeconds(10),
                CancellationToken.None).GetAwaiter().GetResult();

            using (var doc = JsonDocument.Parse(legacyJson.Trim()))
            {
                if (config.RetainLegacyDenyRules && doc.RootElement.GetProperty("activeTaskCount").GetInt32() > 0)
                    findings.Add("旧版任务仍可运行");
                var pc = doc.RootElement.GetProperty("legacyProcCount");
                if (pc.GetInt32() > 0)
                    findings.Add($"发现正在运行的旧版守护脚本进程 ({pc.GetInt32()} 个)");
                if (doc.RootElement.TryGetProperty("legacyFwCount", out var fc) && fc.GetInt32() > 0)
                    findings.Add($"发现旧版 IP-Guard 2.x 防火墙规则 ({fc.GetInt32()} 条)");
            }

            var hostsPath = Path.Combine(winDir, "System32", "drivers", "etc", "hosts");
            if (File.Exists(hostsPath))
            {
                var bytes = File.ReadAllBytes(hostsPath);
                var inspected = HostsManagedFileEngine.InspectBytes(bytes);
                if (inspected.LegacyV2MarkerPresent)
                    findings.Add("发现旧版 IP-Guard 2.x hosts 管理段");
            }

            return findings.Count > 0
                ? new LegacyConflictReport(LegacyConflictStatus.ConflictDetected, findings)
                : new LegacyConflictReport(LegacyConflictStatus.Clear, findings);
        }
        catch
        {
            return new LegacyConflictReport(LegacyConflictStatus.Unknown, new[] { "旧版冲突核查过程中发生异常，按未知状态拒绝启动" });
        }
    }
}

public sealed class WindowsNetworkFingerprintProvider : INetworkFingerprintProvider
{
    private readonly IProxyPolicyResolver _proxyResolver;

    public WindowsNetworkFingerprintProvider(IProxyPolicyResolver proxyResolver)
    {
        _proxyResolver = proxyResolver;
    }

    public string GetFingerprint(GuardServiceConfig config)
    {
        var parts = new List<string>();
        var route = _proxyResolver.Resolve(config);
        parts.Add($"{route.RouteKind}:{route.ProxyUri ?? "none"}");

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            parts.Add(nic.Id);
            var props = nic.GetIPProperties();
            foreach (var u in props.UnicastAddresses) parts.Add(u.Address.ToString());
            foreach (var g in props.GatewayAddresses) parts.Add(g.Address.ToString());
            foreach (var d in props.DnsAddresses) parts.Add(d.ToString());
        }

        parts.Sort(StringComparer.Ordinal);
        return string.Join("|", parts);
    }
}

public sealed class WindowsExclusiveLockPort : IExclusiveLockPort
{
    public IDisposable? TryAcquire(string lockName)
    {
        // Name lifetime follows the open handle and is independent of async thread switches.
        var handle = new Mutex(false, lockName, out bool created);
        if (created) return handle;
        handle.Dispose();
        return null;
    }
}

/// <summary>
/// Admin-only local-only controlled manual block/unblock named pipe channel.
/// - Single connection read/write timeout NEVER terminates the listener loop (continues accepting future connections).
/// - Denies remote/network logon SID (S-1-5-2) both in PipeSecurity ACL and impersonated WindowsIdentity groups.
/// - Cancels per-request CommandToken immediately on wait timeout or client disconnect so stale requests
///   (especially UNBLOCK!) are NEVER applied lazily later!
/// - Returns "OK\n" ONLY after verified coordinator execution (never queued ACK!).
/// </summary>
public sealed class WindowsAdminNamedPipeControl : IManualControlChannel, IDisposable
{
    private readonly ConcurrentQueue<ManualControlCommand> _queue = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly string _pipeName;
    private readonly string _authorizedTargetSid;
    private readonly Func<long> _getControlGeneration;
    private readonly Task _listenerTask;

    public WindowsAdminNamedPipeControl(string pipeName, string authorizedTargetSid, Func<long> getControlGeneration)
    {
        _pipeName = pipeName;
        _authorizedTargetSid = authorizedTargetSid;
        _getControlGeneration = getControlGeneration;
        _listenerTask = Task.Run(ListenLoopAsync);
    }

    public bool TryDequeue(out ManualControlCommand? command) => _queue.TryDequeue(out command);

    private async Task ListenLoopAsync()
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        while (!_cts.IsCancellationRequested)
        {
            try
            {
                using var server = NamedPipeServerStreamAcl.Create(
                    _pipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    128,
                    128,
                    pipeSecurity);

                await server.WaitForConnectionAsync(_cts.Token);

                // 1. Read bounded command bytes FIRST with 3s read timeout — single-client timeout must NOT kill listener!
                int n;
                var buf = new byte[32];
                try
                {
                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    readCts.CancelAfter(ManualControlProtocol.DefaultReadTimeout);
                    n = await server.ReadAsync(buf, readCts.Token);
                }
                catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
                {
                    // Single client timed out reading -> safely drop this connection and keep listening!
                    continue;
                }

                if (n <= 0)
                {
                    await TryWriteReplyAsync(server, "REJECT_EMPTY\n", _cts.Token);
                    continue;
                }

                var rawToken = Encoding.UTF8.GetString(buf, 0, n);
                if (!ManualControlProtocol.TryParseCommandToken(rawToken, out var kind))
                {
                    await TryWriteReplyAsync(server, "REJECT_INVALID\n", _cts.Token);
                    continue;
                }

                // 2. Impersonate AFTER valid read: verify local-only (not Network SID S-1-5-2), real Admin, AND TargetUserSid!
                string callerSid = string.Empty;
                bool callerIsAdmin = false;
                bool isRemoteNetwork = false;
                server.RunAsClient(() =>
                {
                    using var id = WindowsIdentity.GetCurrent();
                    callerSid = id.User?.Value ?? string.Empty;
                    callerIsAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                    isRemoteNetwork = id.Groups?.Any(g => string.Equals(g.Value, ManualControlProtocol.NetworkLogonSid, StringComparison.OrdinalIgnoreCase)) == true;
                });

                if (isRemoteNetwork || !callerIsAdmin || !string.Equals(callerSid, _authorizedTargetSid, StringComparison.OrdinalIgnoreCase))
                {
                    await TryWriteReplyAsync(server, "REJECT_UNAUTHORIZED\n", _cts.Token);
                    continue;
                }

                // 3. Enqueue with per-request CancellationToken + expiry + generation; cancel immediately on timeout so stale UNBLOCK NEVER executes!
                var now = DateTimeOffset.Now;
                var completion = new TaskCompletionSource<ManualCommandOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
                using var cmdCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                cmdCts.CancelAfter(ManualControlProtocol.DefaultExecutionTimeout);

                _queue.Enqueue(new ManualControlCommand(
                    Kind: kind,
                    CallerSid: callerSid,
                    CallerIsAdministrator: callerIsAdmin,
                    RequestedAt: now,
                    Completion: completion,
                    ExpiresAt: now + ManualControlProtocol.DefaultExecutionTimeout,
                    RequestGeneration: _getControlGeneration(),
                    CommandToken: cmdCts.Token,
                    IsRemoteNetworkLogon: isRemoteNetwork));

                try
                {
                    var outcome = await completion.Task.WaitAsync(cmdCts.Token);
                    await TryWriteReplyAsync(server, ManualControlProtocol.FormatReply(outcome), _cts.Token);
                }
                catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
                {
                    // Cancel command token immediately so if coordinator hasn't applied it yet, it will be rejected!
                    cmdCts.Cancel();
                    await TryWriteReplyAsync(server, "ERROR_TIMEOUT\n", _cts.Token);
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                try { await Task.Delay(300, _cts.Token); } catch { break; }
            }
        }
    }

    private static async Task TryWriteReplyAsync(NamedPipeServerStream server, string text, CancellationToken ct)
    {
        try
        {
            if (!server.IsConnected) return;
            using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            writeCts.CancelAfter(TimeSpan.FromSeconds(2));
            await server.WriteAsync(Encoding.UTF8.GetBytes(text), writeCts.Token);
            await server.FlushAsync(writeCts.Token);
        }
        catch { }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _listenerTask.Wait(500); } catch { }
        _cts.Dispose();
    }
}
