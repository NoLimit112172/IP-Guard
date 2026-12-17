#requires -Version 5.1
# Read only. Check the installed Desktop executable against the effective rule
# store. Package-wide rules and helper executables are outside this path audit.
[CmdletBinding()]
param([string]$OutFile = '')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$result = [ordered]@{
  status = 'unknown'
  version = ''
  note = '无法确认 Claude 安装版本'
  ipv4 = $false
  ipv6 = $false
  udp = $false
}

function Test-UnrestrictedFilter($items) {
  return (@($items).Count -eq 1 -and [string](@($items)[0]) -eq 'Any')
}

function Get-AddressScope([string[]]$ranges) {
  # Recognize the two proxy-only templates in the user's existing policy.
  # Full Internet blocks including loopback do not qualify as proxy-only.
  $scope = ($ranges | Sort-Object -Unique) -join ','
  if ($scope -eq 'Any') { return 'all' }
  if ($scope -eq '0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255') { return 'ipv4' }
  if ($scope -eq '::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') { return 'ipv6' }
  return 'other'
}

try {
  $package = @(Get-AppxPackage -Name Claude | Where-Object { $_.Name -eq 'Claude' })
  if ($package.Count -ne 1 -or -not $package[0].InstallLocation) { throw 'Package unavailable' }
  $result.version = [string]$package[0].Version
  $exe = Join-Path $package[0].InstallLocation 'app\Claude.exe'
  if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Executable unavailable' }

  $result.note = '无法读取生效的防火墙策略'
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if ($profiles.Count -eq 0) { throw 'Missing firewall profiles' }
  $inactive = @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count -gt 0
  $bound = @{}
  foreach ($filter in (Get-NetFirewallApplicationFilter -PolicyStore ActiveStore)) {
    if ($filter.Program -and [Environment]::ExpandEnvironmentVariables($filter.Program) -eq $exe -and
        (!$filter.Package -or $filter.Package -eq 'Any')) {
      $bound[$filter.InstanceID] = $true
    }
  }

  # Match InstanceID in ActiveStore on both sides. Looking up a rule via an
  # associated filter can otherwise return a persistent, inactive rule.
  foreach ($rule in (Get-NetFirewallRule -PolicyStore ActiveStore)) {
    if (!$bound.ContainsKey($rule.InstanceID) -or $rule.Enabled -ne 'True' -or
        $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
        $rule.Profile -ne 'Any' -or $rule.PrimaryStatus -ne 'OK' -or
        $rule.EnforcementStatus -notcontains 'Enforced') { continue }
    $port = $rule | Get-NetFirewallPortFilter
    $addr = $rule | Get-NetFirewallAddressFilter
    if (!(Test-UnrestrictedFilter $port.LocalPort) -or !(Test-UnrestrictedFilter $port.RemotePort) -or
        !(Test-UnrestrictedFilter $addr.LocalAddress)) { continue }
    if (!(Test-UnrestrictedFilter ($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias) -or
        !(Test-UnrestrictedFilter ($rule | Get-NetFirewallInterfaceTypeFilter).InterfaceType) -or
        !(Test-UnrestrictedFilter ($rule | Get-NetFirewallServiceFilter).Service)) { continue }
    $scope = Get-AddressScope $addr.RemoteAddress
    if ($port.Protocol -in @('UDP','17') -and $scope -eq 'all') {
      $result.udp = $true
    } elseif ($port.Protocol -in @('Any','256','TCP','6') -and $scope -in @('ipv4','ipv6')) {
      $result[$scope] = $true
    }
  }
  $missing = @()
  if ($inactive) { $missing += '部分防火墙配置未启用' }
  if (!$result.ipv4) { $missing += 'IPv4' }
  if (!$result.ipv6) { $missing += 'IPv6' }
  if (!$result.udp)  { $missing += 'UDP' }
  if ($missing.Count -gt 0) {
    $result.status = 'missing'
    $result.note = '当前路径未核实 ' + ($missing -join '、')
  } else {
    $result.status = 'ok'
    $result.note = '当前路径匹配 IPv4、IPv6 和 UDP 规则'
  }
} catch {
  # Report the failing stage without publishing machine-specific error text.
  $result.status = 'unknown'
}
$result.ts = (Get-Date).ToString('o')
$json = $result | ConvertTo-Json -Compress
if ($OutFile) {
  $path = [System.IO.Path]::GetFullPath($OutFile)
  $temp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
  try {
    [System.IO.File]::WriteAllText($temp, $json, [System.Text.UTF8Encoding]::new($true))
    if ([System.IO.File]::Exists($path)) {
      # Windows PowerShell otherwise converts $null to an empty path.
      [System.IO.File]::Replace($temp, $path, [System.Management.Automation.Language.NullString]::Value)
    } else {
      [System.IO.File]::Move($temp, $path)
    }
  } finally {
    if ([System.IO.File]::Exists($temp)) { [System.IO.File]::Delete($temp) }
  }
}
$json
