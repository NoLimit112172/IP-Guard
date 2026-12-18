#requires -Version 5.1
[CmdletBinding(DefaultParameterSetName='Preview')]
param(
  [Parameter(ParameterSetName='Preview')][switch]$Preview,
  [Parameter(ParameterSetName='Apply')][switch]$Apply,
  [Parameter(ParameterSetName='Remove')][switch]$Remove
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$igApps=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WindowsApps'
$igBuildPattern='([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_(x64|x86|arm64)'
$igRanges=@{
  '4'=@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255')
  '6'=@('::','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
}
$sha=[Security.Cryptography.SHA256]::Create()
try {
  $digest=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($PSScriptRoot.ToLowerInvariant()))
  $igRuleKey=[BitConverter]::ToString($digest,0,12).Replace('-','')
} finally { $sha.Dispose() }

function Get-IgClaudeTarget {
  $items=@(Get-AppxPackage -Name Claude | Where-Object {
    $_.Name -eq 'Claude' -and $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'
  })
  if (!$items.Count) { return }
  $p=$items[0]
  if ($items.Count -ne 1 -or $p.Status -ne 'Ok' -or $p.IsDevelopmentMode -or
      $p.PublisherId -ne 'pzs8sxrjxfjjc' -or $p.SignatureKind -notin @('Developer','Enterprise','Store') -or
      $p.PackageFullName -notmatch ('^Claude_'+$igBuildPattern+'__pzs8sxrjxfjjc\z') -or
      $Matches[1] -ne [string]$p.Version) { throw 'Unexpected package' }
  $build=$Matches[1]+'_'+$Matches[2]
  $root=Join-Path $igApps $p.PackageFullName
  $exe=Join-Path $root 'app\Claude.exe'
  if ($p.InstallLocation -ne $root -or !(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Unexpected path' }
  foreach ($path in @((Split-Path -Parent $igApps),$igApps,$root,($root+'\app'),$exe)) {
    if ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Link' }
  }
  return $build
}

function Get-IgRuleSpec([string]$build,[string]$family) {
  @{
    Name="IPGuard-Desktop-$igRuleKey-$build-IPv$family"
    Group="IP-Guard Claude Desktop $igRuleKey"
    DisplayName="IP-Guard Claude Desktop $build IPv$family"
    Description='Block off-host connections for this Claude Desktop executable. Preserve loopback.'
    Program=(Join-Path $igApps ('Claude_'+$build+'__pzs8sxrjxfjjc\app\Claude.exe'))
    Profile='Any'; Direction='Outbound'; Action='Block'; Protocol='Any'; Enabled='True'
    RemoteAddress=$igRanges[$family]
  }
}

function Test-IgRuleScope($rule,$spec) {
  if ($rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
      $rule.Enabled -ne 'True' -or $rule.Profile -ne 'Any') { return $false }
  $app=$rule | Get-NetFirewallApplicationFilter
  if ($app.Program -ne $spec.Program -or ($app.Package -and $app.Package -ne 'Any')) { return $false }
  $port=$rule | Get-NetFirewallPortFilter
  if ($port.Protocol -notin @('Any','256') -or ($port.LocalPort -join ',') -ne 'Any' -or
      ($port.RemotePort -join ',') -ne 'Any') { return $false }
  $addr=$rule | Get-NetFirewallAddressFilter
  if (($addr.LocalAddress -join ',') -ne 'Any' -or
      ($addr.RemoteAddress | Sort-Object) -join ',' -ne ($spec.RemoteAddress -join ',')) { return $false }
  $sec=$rule | Get-NetFirewallSecurityFilter
  return (($sec.LocalUser -join ',') -eq 'Any' -and ($sec.RemoteUser -join ',') -eq 'Any' -and
    ($sec.RemoteMachine -join ',') -eq 'Any' -and $sec.Authentication -eq 'NotRequired' -and $sec.Encryption -eq 'NotRequired' -and
    (($rule | Get-NetFirewallServiceFilter).Service -join ',') -eq 'Any' -and
    (($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias -join ',') -eq 'Any' -and
    (($rule | Get-NetFirewallInterfaceTypeFilter).InterfaceType -join ',') -eq 'Any')
}

# Limit enumeration to this executable. Query the rule by ID in ActiveStore as well.
function Get-IgActiveRules([string]$program) {
  try {
    $filters=@(Get-NetFirewallApplicationFilter -Program $program -PolicyStore ActiveStore)
  } catch {
    if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { return }
    throw
  }
  foreach ($f in $filters) {
    if ($f.Program -ne $program -or !$f.InstanceID) { continue }
    $name=[Management.Automation.WildcardPattern]::Escape($f.InstanceID)
    Get-NetFirewallRule -Name $name -PolicyStore ActiveStore | Where-Object {
      $_.InstanceID -eq $f.InstanceID -and $_.PrimaryStatus -eq 'OK' -and $_.EnforcementStatus -contains 'Enforced'
    }
  }
}

function Remove-IgManagedRules([string[]]$names) {
  # Reconstruct the exact path from the identifier even after a package upgrade.
  $prefix="IPGuard-Desktop-$igRuleKey-"
  $owned=Get-NetFirewallRule -Name ($prefix+'*') -PolicyStore PersistentStore
  foreach ($rule in $owned) {
    if ($names -and $rule.Name -notin $names) { continue }
    if ($rule.Name -cnotmatch ('^'+$prefix+$igBuildPattern+'-IPv([46])\z')) { continue }
    $spec=Get-IgRuleSpec ($Matches[1]+'_'+$Matches[2]) $Matches[3]
    if ($rule.Name -cne $spec.Name -or $rule.Group -cne $spec.Group -or
        $rule.DisplayName -cne $spec.DisplayName -or $rule.Description -cne $spec.Description -or
        $rule.EdgeTraversalPolicy -ne 'Block' -or $rule.Owner -or !(Test-IgRuleScope $rule $spec)) {
      Write-Warning '已保留修改过或归属不明的防火墙规则。'
      continue
    }
    $rule | Remove-NetFirewallRule -Confirm:$false
  }
}

function Invoke-IgFirewallUpdate {
  if ($Remove) { Remove-IgManagedRules; return '已完成本安装的防火墙规则清理。' }
  $build=Get-IgClaudeTarget
  if (!$build) { return '未找到受支持的 Claude Desktop 应用包，未做更改。' }
  $specs=@(Get-IgRuleSpec $build '4'; Get-IgRuleSpec $build '6')
  $active=@(Get-IgActiveRules $specs[0].Program)
  $created=@()
  $existing=@()
  if ($Apply) {
    $existing=@(Get-NetFirewallRule -Name "IPGuard-Desktop-$igRuleKey-*" -PolicyStore PersistentStore)
  }
  try {
    foreach ($spec in $specs) {
      $label=$spec.DisplayName
      if ($active | Where-Object { Test-IgRuleScope $_ $spec }) {
        Write-Output "$label 已有生效规则。"
        continue
      }
      if (!$Apply) { Write-Output "$label 缺少匹配规则，预览未写入。"; continue }
      # New only: an existing rule with this ID must never be overwritten.
      if ($spec.Name -in $existing.Name) { throw 'Rule ID already in use' }
      New-NetFirewallRule @spec -PolicyStore PersistentStore | Out-Null
      $created+=$spec.Name
      $rule=Get-NetFirewallRule -Name $spec.Name -PolicyStore ActiveStore
      if ($rule.PrimaryStatus -ne 'OK' -or $rule.EnforcementStatus -notcontains 'Enforced' -or
          !(Test-IgRuleScope $rule $spec)) { throw 'Rule not active' }
    }
  } catch {
    if ($created.Count) { Remove-IgManagedRules $created }
    throw
  }
  if ($Apply) { '已新增并核验 '+$created.Count+' 条防火墙规则。' }
}

function Invoke-IgFirewallSync {
  if (!$Apply -and !$Remove) { Invoke-IgFirewallUpdate; return }
  $mutex=[Threading.Mutex]::new($false,'Local\IPGuard-Firewall-'+$igRuleKey)
  $held=$false
  try {
    try { $held=$mutex.WaitOne(45000) }
    catch [Threading.AbandonedMutexException] { $held=$true }
    if (!$held) { throw 'Firewall sync busy' }
    Invoke-IgFirewallUpdate
  } finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
  }
}

if ($MyInvocation.InvocationName -ne '.') {
  $env:PSModulePath=Join-Path $PSHOME 'Modules'
  try { Invoke-IgFirewallSync }
  catch { Write-Warning '无法完成防火墙维护。请检查管理员权限、应用包路径和现有规则，运行预览核对结果。'; exit 1 }
}
