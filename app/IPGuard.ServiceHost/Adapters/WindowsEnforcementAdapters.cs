using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IPGuard.Core.IO;
using IPGuard.Engine;
using IPGuard.Service.Adapters;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;

namespace IPGuard.ServiceHost.Adapters;

/// <summary>
/// Production Windows hosts adapter fixed strictly to %SystemRoot%\System32\drivers\etc\hosts.
/// Never accepts arbitrary user-supplied paths.
/// </summary>
public sealed class WindowsHostsFilePort : IHostsFilePort
{
    private readonly string _hostsPath;
    private readonly string _backupPath;

    public WindowsHostsFilePort(string isolatedStateDirectory)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        _hostsPath = Path.Combine(winDir, "System32", "drivers", "etc", "hosts");
        _backupPath = Path.Combine(isolatedStateDirectory, "hosts.3.0.backup");
    }

    public HostsInspectionResult Inspect(IReadOnlyList<string>? domains = null)
    {
        if (SafeFileReader.HasReparsePointInPath(_hostsPath))
            throw new IOException("Refusing to inspect redirected hosts file");
        var bytes = File.Exists(_hostsPath) ? File.ReadAllBytes(_hostsPath) : Array.Empty<byte>();
        return HostsManagedFileEngine.InspectBytes(bytes, domains);
    }

    public HostsApplyResult Apply(bool block, IReadOnlyList<string>? domains = null)
    {
        if (SafeFileReader.HasReparsePointInPath(_hostsPath) || SafeFileReader.HasReparsePointInPath(_backupPath))
            return new HostsApplyResult(false, false, "REPARSE_POINT", "拒绝更改重解析点 hosts 或备份路径");
        return HostsManagedFileEngine.ApplyToFile(_hostsPath, _backupPath, block, domains);
    }
}

/// <summary>
/// Production Claude-only process terminator hardened against PID reuse & impersonation:
/// - Opens and pins the Win32 process handle across token-owner inspection, package-identity / image-path check, AND TerminateProcess.
/// - Verifies process TokenUser SID == configured TargetUserSid (never kills other users' processes or system processes).
/// - Verifies exact trusted MSIX PackageFullName (Claude_<ver>_<arch>__pzs8sxrjxfjjc) + standard WindowsApps\...\app\Claude.exe path
///   with zero reparse points (never matches generic contains("claude")!).
/// - Reports failure (never lies Success=true) when access is denied or a verified target remains running!
/// </summary>
public sealed partial class WindowsProcessTerminator : IProcessTerminator
{
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_SYNCHRONIZE = 0x00100000;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUser = 1;
    private const uint WAIT_OBJECT_0 = 0x00000000;

    [GeneratedRegex(@"^Claude_[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+_(x64|x86|arm64)__pzs8sxrjxfjjc$", RegexOptions.CultureInvariant)]
    private static partial Regex TrustedClaudePackageRegex();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackageFullName(IntPtr hProcess, ref int packageFullNameLength, StringBuilder? packageFullName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public IntPtr UserSid;
        public uint Attributes;
    }

    private readonly string _targetUserSid;
    private readonly string _windowsAppsRoot;

    public WindowsProcessTerminator(string targetUserSid)
    {
        _targetUserSid = targetUserSid;
        _windowsAppsRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
    }

    public async Task<ProcessStopResult> StopVerifiedClaudeProcessesAsync(
        IReadOnlyList<string> allowedNames,
        int graceMs,
        CancellationToken ct)
    {
        var validNames = allowedNames
            .Where(n => GuardServiceConfig.AllowedClaudeProcessNames.Contains(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (validNames.Count == 0)
            return new ProcessStopResult(true, 0, 0, null);

        var pinnedHandles = new List<(Process Proc, IntPtr Handle)>();
        int accessDenied = 0;

        try
        {
            var seenPids = new HashSet<int>();
            foreach (var name in validNames)
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    if (!seenPids.Add(p.Id))
                    {
                        p.Dispose();
                        continue;
                    }

                    IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, p.Id);
                    if (hProc == IntPtr.Zero)
                    {
                        accessDenied++;
                        p.Dispose();
                        continue;
                    }

                    var verdict = VerifyPinnedHandleIsTrustedTargetClaude(hProc);
                    if (verdict == TargetVerifyResult.Match)
                    {
                        pinnedHandles.Add((p, hProc));
                    }
                    else
                    {
                        if (verdict == TargetVerifyResult.AccessDenied)
                            accessDenied++;
                        CloseHandle(hProc);
                        p.Dispose();
                    }
                }
            }

            if (pinnedHandles.Count == 0)
            {
                return accessDenied > 0
                    ? new ProcessStopResult(false, 0, accessDenied, "PROCESS_ACCESS_DENIED")
                    : new ProcessStopResult(true, 0, 0, null);
            }

            foreach (var (proc, _) in pinnedHandles)
            {
                try { proc.CloseMainWindow(); } catch { }
            }

            await Task.Delay(Math.Clamp(graceMs, 100, 3000), ct);

            int killed = 0;
            int remaining = 0;
            foreach (var (_, hProc) in pinnedHandles)
            {
                // Still holding exact pinned handle -> zero PID reuse race!
                if (WaitForSingleObject(hProc, 0) == WAIT_OBJECT_0)
                    continue;

                if (TerminateProcess(hProc, 1))
                {
                    killed++;
                    if (WaitForSingleObject(hProc, 300) != WAIT_OBJECT_0)
                        remaining++;
                }
                else
                {
                    remaining++;
                }
            }

            if (remaining > 0 || accessDenied > 0)
                return new ProcessStopResult(false, killed, remaining + accessDenied,
                    remaining > 0 ? "CLAUDE_PROCESS_STILL_RUNNING" : "PROCESS_ACCESS_DENIED");

            return new ProcessStopResult(true, killed, 0, null);
        }
        finally
        {
            foreach (var (proc, hProc) in pinnedHandles)
            {
                CloseHandle(hProc);
                proc.Dispose();
            }
        }
    }

    private enum TargetVerifyResult { NotTarget, Match, AccessDenied }

    private TargetVerifyResult VerifyPinnedHandleIsTrustedTargetClaude(IntPtr hProc)
    {
        // 1. Verify process token owner SID matches TargetUserSid!
        var ownerSid = TryGetTokenOwnerSid(hProc);
        if (ownerSid is null)
            return TargetVerifyResult.AccessDenied;
        if (!string.Equals(ownerSid, _targetUserSid, StringComparison.OrdinalIgnoreCase))
            return TargetVerifyResult.NotTarget;

        // 2. Query full image path on pinned handle
        var pathBuf = new StringBuilder(1024);
        int size = pathBuf.Capacity;
        if (!QueryFullProcessImageNameW(hProc, 0, pathBuf, ref size))
            return TargetVerifyResult.AccessDenied;
        var imagePath = pathBuf.ToString();

        // 3. Verify package identity for Claude Desktop MSIX (exact package family + exact WindowsApps path + zero reparse points)
        int pkgLen = 0;
        int rc = GetPackageFullName(hProc, ref pkgLen, null);
        if (rc == 122 && pkgLen > 0) // ERROR_INSUFFICIENT_BUFFER -> process has MSIX package identity
        {
            var pkgBuf = new StringBuilder(pkgLen);
            if (GetPackageFullName(hProc, ref pkgLen, pkgBuf) == 0)
            {
                var pkgFull = pkgBuf.ToString();
                if (!TrustedClaudePackageRegex().IsMatch(pkgFull))
                    return TargetVerifyResult.NotTarget;

                var expectedExe = Path.Combine(_windowsAppsRoot, pkgFull, "app", "Claude.exe");
                if (!string.Equals(imagePath, expectedExe, StringComparison.OrdinalIgnoreCase))
                    return TargetVerifyResult.NotTarget;

                if (SafeFileReader.HasReparsePointInPath(imagePath))
                    return TargetVerifyResult.AccessDenied;

                return TargetVerifyResult.Match;
            }
            return TargetVerifyResult.AccessDenied;
        }

        // A real unpackaged executable has no MSIX identity. Distinguish that case
        // from a package inspection failure rather than silently reporting success.
        return rc == 15700 /* APPMODEL_ERROR_NO_PACKAGE */
            ? TargetVerifyResult.NotTarget
            : TargetVerifyResult.AccessDenied;
    }

    private static string? TryGetTokenOwnerSid(IntPtr hProc)
    {
        if (!OpenProcessToken(hProc, TOKEN_QUERY, out var hToken))
            return null;
        try
        {
            GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, out int len);
            if (len <= 0) return null;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                if (!GetTokenInformation(hToken, TokenUser, buf, len, out _))
                    return null;
                var tu = Marshal.PtrToStructure<TOKEN_USER>(buf);
                return new SecurityIdentifier(tu.UserSid).Value;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally { CloseHandle(hToken); }
    }
}

/// <summary>
/// Production Windows Appx + Dual-Store NetSecurity Firewall adapter using fixed embedded PowerShell 5.1 scripts
/// and AdapterDataParsers. Queries real ActiveStore vs PersistentStore and all 7 firewall filter cmdlets.
/// Throws on query failure so unknown state is NEVER disguised as an empty rule set!
/// </summary>
public sealed class WindowsFirewallPlatformPort : IFirewallPlatformPort
{
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(20);

    public async Task<IReadOnlyList<InstalledAppxCandidate>> ListClaudePackagesAsync(string targetUserSid, CancellationToken ct)
    {
        var stdin = JsonSerializer.Serialize(new { sid = targetUserSid });
        var stdout = await WindowsPowerShellRunner.RunFixedScriptAsync(WindowsPowerShellRunner.ScriptListAppx, stdin, CommandTimeout, ct);
        return AdapterDataParsers.ParseAppxPackagesJson(stdout, targetUserSid);
    }

    public async Task<(bool Readable, bool AllProfilesEnabled)> CheckFirewallProfilesAsync(CancellationToken ct)
    {
        try
        {
            var stdout = await WindowsPowerShellRunner.RunFixedScriptAsync(WindowsPowerShellRunner.ScriptGetFirewallProfiles, "{}", CommandTimeout, ct);
            return AdapterDataParsers.ParseFirewallProfilesJson(stdout);
        }
        catch
        {
            return (false, false);
        }
    }

    public async Task<IReadOnlyList<FirewallRuleRecord>> GetActiveRulesAsync(CancellationToken ct)
    {
        var stdout = await WindowsPowerShellRunner.RunFixedScriptAsync(
            WindowsPowerShellRunner.ScriptGetFirewallRules,
            JsonSerializer.Serialize(new { store = "ActiveStore" }),
            CommandTimeout, ct);
        return AdapterDataParsers.ParseFirewallRulesJson(stdout, isActiveStore: true);
    }

    public async Task<IReadOnlyList<FirewallRuleRecord>> GetPersistentRulesAsync(CancellationToken ct)
    {
        var stdout = await WindowsPowerShellRunner.RunFixedScriptAsync(
            WindowsPowerShellRunner.ScriptGetFirewallRules,
            JsonSerializer.Serialize(new { store = "PersistentStore" }),
            CommandTimeout, ct);
        return AdapterDataParsers.ParseFirewallRulesJson(stdout, isActiveStore: false);
    }

    public async Task AddPersistentRuleAsync(FirewallRuleSpec spec, CancellationToken ct)
    {
        var expected = RebuildOwnedSpec(spec.Name);
        if (spec.DisplayName != expected.DisplayName || spec.Group != expected.Group ||
            spec.Description != expected.Description || spec.Program != expected.Program ||
            spec.Family != expected.Family || !spec.RemoteAddresses.SequenceEqual(expected.RemoteAddresses))
            throw new InvalidOperationException("Refusing to create a noncanonical firewall rule");
        var payload = RulePayload(expected);
        await WindowsPowerShellRunner.RunFixedScriptAsync(WindowsPowerShellRunner.ScriptAddFirewallRule, payload, CommandTimeout, ct);
    }

    public async Task RemovePersistentRuleAsync(string ruleName, CancellationToken ct)
    {
        var payload = RulePayload(RebuildOwnedSpec(ruleName));
        await WindowsPowerShellRunner.RunFixedScriptAsync(WindowsPowerShellRunner.ScriptRemoveFirewallRule, payload, CommandTimeout, ct);
    }

    private static FirewallRuleSpec RebuildOwnedSpec(string ruleName)
    {
        var m = Regex.Match(ruleName, @"\AIPGuard3-Desktop-([A-F0-9]{24})-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+_(?:x64|x86|arm64))-(IPv[46]|UDP)\z", RegexOptions.CultureInvariant);
        if (!m.Success || m.Groups[1].Value != FirewallSyncEngine.ComputeV3RuleKey(AppContext.BaseDirectory))
            throw new InvalidOperationException("Refusing to modify a rule outside this V3 installation");

        var key = m.Groups[1].Value;
        var build = m.Groups[2].Value;
        var suffix = m.Groups[3].Value;
        var family = suffix == "IPv4" ? "4" : suffix == "IPv6" ? "6" : "UDP";
        var appsRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        return FirewallSyncEngine.BuildV3RuleSpec(key, build, family, appsRoot);
    }

    private static string RulePayload(FirewallRuleSpec spec) =>
        JsonSerializer.Serialize(new
        {
            name = spec.Name,
            displayName = spec.DisplayName,
            group = spec.Group,
            description = spec.Description,
            program = spec.Program,
            protocol = string.Equals(spec.Family, "UDP", StringComparison.OrdinalIgnoreCase) ? "UDP" : "Any",
            remoteAddresses = spec.RemoteAddresses
        });
}
