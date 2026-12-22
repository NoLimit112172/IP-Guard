using System.Diagnostics;
using System.Text;

namespace IPGuard.ServiceHost.Adapters;

/// <summary>
/// Controlled, zero-concatenation system Windows PowerShell 5.1 runner for Appx and NetSecurity modules.
/// - Invokes ONLY %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe with -NoLogo -NoProfile -NonInteractive
///   (NO -ExecutionPolicy Bypass needed or used; never alters system execution policy).
/// - Pins PSModulePath strictly to %SystemRoot%\System32\WindowsPowerShell\v1.0\Modules.
/// - Batch-enumerates ApplicationFilter once + matches by InstanceID in the same PolicyStore (O(relevant) instead of O(all system rules)).
/// - Re-verifies full expected metadata + all 7 filters atomically inside ScriptRemoveFirewallRule right before removal.
/// </summary>
public static class WindowsPowerShellRunner
{
    public const string ScriptListAppx = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$in = [Console]::In.ReadToEnd() | ConvertFrom-Json
$sid = [string]$in.sid
$apps = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsApps'
$pkgs = @(Get-AppxPackage -Name Claude -User $sid | Where-Object { $_.Name -eq 'Claude' -and $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' })
$out = @(foreach ($p in $pkgs) {
  $exe = if ($p.InstallLocation) { Join-Path $p.InstallLocation 'app\Claude.exe' } else { '' }
  $exists = ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf))
  $hasLink = $false
  $appDir = if ($p.InstallLocation) { Join-Path $p.InstallLocation 'app' } else { '' }
  foreach ($path in @((Split-Path -Parent $apps), $apps, $p.InstallLocation, $appDir, $exe)) {
    if ($path -and (Test-Path -LiteralPath $path)) {
      if ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { $hasLink = $true }
    }
  }
  [ordered]@{
    Name = [string]$p.Name
    PackageFamilyName = [string]$p.PackageFamilyName
    PackageFullName = [string]$p.PackageFullName
    Version = [string]$p.Version
    PublisherId = [string]$p.PublisherId
    Status = [string]$p.Status
    SignatureKind = [string]$p.SignatureKind
    IsDevelopmentMode = [bool]$p.IsDevelopmentMode
    InstallLocation = [string]$p.InstallLocation
    ExecutableExists = [bool]$exists
    HasReparsePoint = [bool]$hasLink
  }
})
ConvertTo-Json -InputObject $out -Compress -Depth 4
""";

    public const string ScriptGetFirewallProfiles = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
  [ordered]@{ Name = [string]$_.Name; Enabled = ($_.Enabled -eq 'True') }
})
ConvertTo-Json -InputObject $profiles -Compress -Depth 3
""";

    // Index each policy store once, including all V3 names (even if edited) and installed
    // Claude outbound blocks for active coverage. Pipeline batches avoid a CIM call per rule/filter.
    public const string ScriptGetFirewallRules = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$in = [Console]::In.ReadToEnd() | ConvertFrom-Json
$store = if ($in.store -eq 'ActiveStore') { 'ActiveStore' } else { 'PersistentStore' }
$selected = @{}
$appsPrefix = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsApps') + '\'
$appById = @{}
foreach ($af in @(Get-NetFirewallApplicationFilter -PolicyStore $store)) {
  if ($af.Program -or $af.InstanceID -like 'IPGuard3-Desktop-*') {
    $expanded = [Environment]::ExpandEnvironmentVariables([string]$af.Program)
    if ($af.InstanceID -like 'IPGuard3-Desktop-*' -or ($store -eq 'ActiveStore' -and $expanded.StartsWith($appsPrefix,[StringComparison]::OrdinalIgnoreCase) -and $expanded.Substring($appsPrefix.Length) -match '^Claude_[0-9.]+_(x64|x86|arm64)__pzs8sxrjxfjjc\\app\\Claude\.exe$' -and [IO.File]::Exists($expanded))) {
      if ($appById.ContainsKey([string]$af.InstanceID)) { throw 'Duplicate application filter' }
      $appById[[string]$af.InstanceID] = $af
    }
  }
}
foreach ($r in @(Get-NetFirewallRule -PolicyStore $store)) {
  $id = [string]$r.InstanceID
  if ($r.Name -like 'IPGuard3-Desktop-*' -or ($store -eq 'ActiveStore' -and $r.Direction -eq 'Outbound' -and $r.Action -eq 'Block' -and $appById.ContainsKey($id))) {
    if ($selected.ContainsKey($id)) { throw 'Duplicate firewall rule instance' }
    $selected[$id] = $r
  }
}
if ($selected.Count -eq 0) { '[]'; exit }
function Index-GuardFilters([object[]]$filters) {
  $map = @{}
  foreach ($f in $filters) {
    $id = [string]$f.InstanceID
    if ($selected.ContainsKey($id)) {
      if ($map.ContainsKey($id)) { throw 'Duplicate firewall filter instance' }
      $map[$id] = $f
    }
  }
  if ($map.Count -ne $selected.Count) { throw "Firewall filter mismatch" }
  return $map
}
$ports = Index-GuardFilters @($selected.Values | Get-NetFirewallPortFilter)
$addresses = Index-GuardFilters @($selected.Values | Get-NetFirewallAddressFilter)
$security = Index-GuardFilters @($selected.Values | Get-NetFirewallSecurityFilter)
$services = Index-GuardFilters @($selected.Values | Get-NetFirewallServiceFilter)
$interfaces = Index-GuardFilters @($selected.Values | Get-NetFirewallInterfaceFilter)
$types = Index-GuardFilters @($selected.Values | Get-NetFirewallInterfaceTypeFilter)
$out = @(foreach ($r in $selected.Values) {
  $id = [string]$r.InstanceID
  $app = $appById[$id]
  if (!$app) { throw 'Missing application filter' }
  $prog = if ($app.Program) { [Environment]::ExpandEnvironmentVariables([string]$app.Program) } else { '' }
  $port = $ports[$id]
  $addr = $addresses[$id]
  $sec = $security[$id]
  $svc = $services[$id]
  $iface = $interfaces[$id]
  $itype = $types[$id]
  [ordered]@{
    Name = [string]$r.Name
    InstanceID = [string]$r.InstanceID
    Group = [string]$r.Group
    DisplayName = [string]$r.DisplayName
    Description = [string]$r.Description
    Program = $prog
    Package = [string]$app.Package
    Direction = [string]$r.Direction
    Action = [string]$r.Action
    Profile = [string]$r.Profile
    Protocol = [string]$port.Protocol
    Enabled = ($r.Enabled -eq 'True')
    LocalPort = @($port.LocalPort | ForEach-Object { [string]$_ })
    RemotePort = @($port.RemotePort | ForEach-Object { [string]$_ })
    LocalAddress = @($addr.LocalAddress | ForEach-Object { [string]$_ })
    RemoteAddress = @($addr.RemoteAddress | ForEach-Object { [string]$_ })
    LocalUser = @($sec.LocalUser | ForEach-Object { [string]$_ })
    RemoteUser = @($sec.RemoteUser | ForEach-Object { [string]$_ })
    RemoteMachine = @($sec.RemoteMachine | ForEach-Object { [string]$_ })
    Authentication = [string]$sec.Authentication
    Encryption = [string]$sec.Encryption
    Service = @($svc.Service | ForEach-Object { [string]$_ })
    InterfaceAlias = @($iface.InterfaceAlias | ForEach-Object { [string]$_ })
    InterfaceType = @($itype.InterfaceType | ForEach-Object { [string]$_ })
    EdgeTraversalPolicy = [string]$r.EdgeTraversalPolicy
    Owner = [string]$r.Owner
    PrimaryStatus = [string]$r.PrimaryStatus
    EnforcementStatus = @($r.EnforcementStatus | ForEach-Object { [string]$_ })
  }
})
ConvertTo-Json -InputObject $out -Compress -Depth 5
""";

    public const string ScriptAddFirewallRule = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$in = [Console]::In.ReadToEnd() | ConvertFrom-Json
$proto = if ($in.protocol -eq 'UDP') { 'UDP' } else { 'Any' }
$params = @{
  Name = [string]$in.name
  DisplayName = [string]$in.displayName
  Group = [string]$in.group
  Description = [string]$in.description
  Program = [string]$in.program
  Direction = 'Outbound'
  Action = 'Block'
  Profile = 'Any'
  Protocol = $proto
  Enabled = 'True'
  RemoteAddress = @($in.remoteAddresses | ForEach-Object { [string]$_ })
  PolicyStore = 'PersistentStore'
}
New-NetFirewallRule @params | Out-Null
'{"ok":true}'
""";

    // Atomic in-script re-verification BEFORE removal: verifies uniqueness, exact metadata, ownership, AND all 7 filters!
    // Refuses to delete if the rule was modified between check and delete (prevents TOCTOU deletion of edited/manual rules!).
    public const string ScriptRemoveFirewallRule = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$in = [Console]::In.ReadToEnd() | ConvertFrom-Json
$name = [string]$in.name
$escaped = [Management.Automation.WildcardPattern]::Escape($name)
$hits = @(Get-NetFirewallRule -Name $escaped -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $name })
if ($hits.Count -ne 1) { throw 'Unique rule not found' }
$r = $hits[0]
if ($r.Name -cne [string]$in.name -or $r.DisplayName -cne [string]$in.displayName -or
    $r.Group -cne [string]$in.group -or $r.Description -cne [string]$in.description -or
    $r.Direction -ne 'Outbound' -or $r.Action -ne 'Block' -or $r.Enabled -ne 'True' -or
    $r.Profile -ne 'Any' -or $r.EdgeTraversalPolicy -ne 'Block' -or $r.Owner) {
  throw 'Rule metadata or ownership mismatch'
}
$app = $r | Get-NetFirewallApplicationFilter
$prog = if ($app.Program) { [Environment]::ExpandEnvironmentVariables([string]$app.Program) } else { '' }
if ($prog -cne [string]$in.program -or ($app.Package -and $app.Package -ne 'Any')) { throw 'Application filter mismatch' }
$port = $r | Get-NetFirewallPortFilter
$expectedProto = if ([string]$in.protocol -eq 'UDP') { @('UDP','17') } else { @('Any','256') }
if ($port.Protocol -notin $expectedProto -or ($port.LocalPort -join ',') -ne 'Any' -or ($port.RemotePort -join ',') -ne 'Any') { throw 'Port filter mismatch' }
$addr = $r | Get-NetFirewallAddressFilter
if (($addr.LocalAddress -join ',') -ne 'Any') { throw 'LocalAddress filter mismatch' }
$actualRemote = (@($addr.RemoteAddress | ForEach-Object { ([string]$_).ToLowerInvariant().Replace('::/128','::') }) | Sort-Object) -join ','
$expectedRemote = (@($in.remoteAddresses | ForEach-Object { ([string]$_).ToLowerInvariant().Replace('::/128','::') }) | Sort-Object) -join ','
if ($actualRemote -cne $expectedRemote) { throw 'RemoteAddress filter mismatch' }
$sec = $r | Get-NetFirewallSecurityFilter
if (($sec.LocalUser -join ',') -ne 'Any' -or ($sec.RemoteUser -join ',') -ne 'Any' -or
    ($sec.RemoteMachine -join ',') -ne 'Any' -or $sec.Authentication -ne 'NotRequired' -or
    $sec.Encryption -ne 'NotRequired' -or
    (($r | Get-NetFirewallServiceFilter).Service -join ',') -ne 'Any' -or
    (($r | Get-NetFirewallInterfaceFilter).InterfaceAlias -join ',') -ne 'Any' -or
    (($r | Get-NetFirewallInterfaceTypeFilter).InterfaceType -join ',') -ne 'Any') {
  throw 'Extended filter mismatch'
}
$r | Remove-NetFirewallRule -Confirm:$false
'{"ok":true}'
""";

    // Single lightweight read-only check for legacy 2.x processes AND targeted IPGuard-Desktop-* firewall rules only!
    // Cleanly distinguishes NotFound (0 rules) from real query failure (throws -> Unknown).
    public const string ScriptDetectLegacyConflicts = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$procs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" | Where-Object {
  $_.CommandLine -and ($_.CommandLine -match 'guard\.ps1|firewall-sync\.ps1')
})
$fwCount = 0
try {
  $fwCount = @(Get-NetFirewallRule -Name 'IPGuard-Desktop-*' -PolicyStore PersistentStore).Count
} catch {
  if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') { throw }
}
ConvertTo-Json -InputObject (@{ legacyProcCount = $procs.Count; legacyFwCount = $fwCount }) -Compress
""";

    public static async Task<string> RunFixedScriptAsync(string fixedScript, string jsonStdin, TimeSpan timeout, CancellationToken ct)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var psExe = Path.Combine(winDir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(fixedScript));

        var psi = new ProcessStartInfo
        {
            FileName = psExe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.Environment["PSModulePath"] = Path.Combine(Path.GetDirectoryName(psExe)!, "Modules");
        // No -ExecutionPolicy Bypass needed with -EncodedCommand; never alters system execution policy.
        psi.ArgumentList.Add("-NoLogo");
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(encoded);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Windows PowerShell 5.1");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);

        try
        {
            await proc.StandardInput.WriteAsync(jsonStdin.AsMemory(), linked.Token);
            proc.StandardInput.Close();

            var outTask = proc.StandardOutput.ReadToEndAsync(linked.Token);
            var errTask = proc.StandardError.ReadToEndAsync(linked.Token);
            await proc.WaitForExitAsync(linked.Token);

            var stdout = await outTask;
            _ = await errTask;
            if (proc.ExitCode != 0)
                throw new InvalidOperationException($"Windows PowerShell helper exited with code {proc.ExitCode}");
            return stdout;
        }
        catch
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            throw;
        }
    }
}
