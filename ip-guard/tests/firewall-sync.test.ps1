#requires -Version 5.1
# Offline tests: only the in-memory package and rule records below are accessed.
$ErrorActionPreference='Stop'
$source=Join-Path (Split-Path -Parent $PSScriptRoot) 'firewall-sync.ps1'
. $source
$igRuleKey='TEST'
$fixture=@{db=@{}; version='1.2.3.4'; family='Claude_pzs8sxrjxfjjc'; tests=0; writes=0; deletes=0}

function Get-AppxPackage {
  param($Name)
  if ($fixture.absent) { return }
  $full='Claude_'+$fixture.version+'_x64__pzs8sxrjxfjjc'
  $path=Join-Path $igApps $full
  if ($fixture.invalidPath) { $path+='.extra' }
  [pscustomobject]@{
    Name='Claude'; Version=$fixture.version; PackageFamilyName=$fixture.family
    PackageFullName=$full; InstallLocation=$path; PublisherId='pzs8sxrjxfjjc'
    Status='Ok'; SignatureKind='Developer'; IsDevelopmentMode=$false
  }
}
function Test-Path { param($LiteralPath,$PathType) return !$fixture.missingExe }
function Get-Item {
  param($LiteralPath,[switch]$Force)
  [pscustomobject]@{Attributes=if ($fixture.link) { [IO.FileAttributes]::ReparsePoint } else { 0 }}
}
function Get-NetFirewallApplicationFilter {
  param($Program,$PolicyStore)
  process {
    if ($Program) { $fixture.db.Values | Where-Object { $_.Program -eq $Program } }
    else { $_ }
  }
}
function Get-NetFirewallRule {
  param($Name,$PolicyStore)
  $fixture.db.Values | Where-Object { $_.Name -like $Name }
}
function Get-NetFirewallPortFilter { process { $_ } }
function Get-NetFirewallAddressFilter { process { $_ } }
function Get-NetFirewallSecurityFilter { process { $_ } }
function Get-NetFirewallServiceFilter { process { $_ } }
function Get-NetFirewallInterfaceFilter { process { $_ } }
function Get-NetFirewallInterfaceTypeFilter { process { $_ } }
function New-NetFirewallRule {
  param($Name,$DisplayName,$Group,$Description,$Program,$Direction,$Action,$Profile,$Protocol,$Enabled,$RemoteAddress,$PolicyStore)
  if ($PolicyStore -ne 'PersistentStore' -or $fixture.db.ContainsKey($Name)) { throw 'Unexpected rule write' }
  if ($fixture.failSecond -and $Name -like '*IPv6') { throw 'Simulated write failure' }
  $fixture.writes++
  $fixture.db[$Name]=[pscustomobject]@{
    Name=$Name; InstanceID=$Name; DisplayName=$DisplayName; Group=$Group; Description=$Description
    Program=$Program; Enabled=$Enabled; Direction=$Direction; Action=$Action; Profile=$Profile
    Protocol=$Protocol; LocalPort='Any'; RemotePort='Any'; RemoteAddress=$RemoteAddress; LocalAddress='Any'
    LocalUser='Any'; RemoteUser='Any'; RemoteMachine='Any'; Authentication='NotRequired'; Encryption='NotRequired'
    Service='Any'; InterfaceAlias='Any'; InterfaceType='Any'; EdgeTraversalPolicy='Block'
    PrimaryStatus='OK'; EnforcementStatus=if ($fixture.inactive) { 'NotApplicable' } else { 'Enforced' }
  }
}
function Remove-NetFirewallRule {
  param([switch]$Confirm)
  process { $fixture.deletes++; $fixture.db.Remove($_.Name) }
}
function Assert-Check([bool]$ok,[string]$message) {
  if (!$ok) { throw $message }
  $fixture.tests++
}
function Invoke-Example([string]$mode,[switch]$ExpectError) {
  $Apply=$mode -eq 'Apply'
  $Remove=$mode -eq 'Remove'
  # The modified-rule fixture is expected to warn and leave that rule alone.
  if ($Remove) { $WarningPreference='SilentlyContinue' }
  $failed=$false
  try { Invoke-IgFirewallSync | Out-Null }
  catch { if (!$ExpectError) { throw }; $failed=$true }
  if ($ExpectError) { Assert-Check $failed 'Expected rejection' }
}

Invoke-Example Preview
Assert-Check ($fixture.writes -eq 0) 'Preview wrote rules'
$fixture.absent=$true
Invoke-Example Apply
Assert-Check (!$fixture.db.Count) 'Absent package'
$fixture.absent=$false
$fixture.family='Claude_test'
Invoke-Example Apply
Assert-Check (!$fixture.db.Count) 'Other publisher'
$fixture.family='Claude_pzs8sxrjxfjjc'
foreach ($flag in 'link','missingExe','invalidPath') {
  $fixture[$flag]=$true
  Invoke-Example Apply -ExpectError
  $fixture[$flag]=$false
}
Assert-Check (!$fixture.writes) 'Invalid targets must not be written'
Invoke-Example Apply
Assert-Check ($fixture.db.Count -eq 2) 'Initial pair'
$four=$fixture.db['IPGuard-Desktop-TEST-1.2.3.4_x64-IPv4']
$six=$fixture.db['IPGuard-Desktop-TEST-1.2.3.4_x64-IPv6']
Assert-Check (($four.RemoteAddress -join ',') -eq '0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255') 'IPv4 scope'
Assert-Check (($six.RemoteAddress -join ',') -eq '::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') 'IPv6 scope'
foreach ($r in $four,$six) {
  Assert-Check ($r.Program -eq (Join-Path $igApps 'Claude_1.2.3.4_x64__pzs8sxrjxfjjc\app\Claude.exe') -and
    $r.Direction -eq 'Outbound' -and $r.Action -eq 'Block' -and $r.Protocol -eq 'Any' -and
    $r.Enabled -eq 'True' -and $r.Profile -eq 'Any') 'Unexpected policy'
}
Invoke-Example Apply
Assert-Check ($fixture.writes -eq 2) 'Unexpected duplicate'
$fixture.db.Remove($six.Name)
Invoke-Example Apply
Assert-Check ($fixture.writes -eq 3 -and $fixture.db.Count -eq 2) 'Single repair'
$fixture.version='2.0.0.0'
Invoke-Example Apply
Assert-Check ($fixture.db.Count -eq 4 -and $fixture.writes -eq 5) 'New version'
$igRuleKey='OTHER'
Invoke-Example Apply
Invoke-Example Remove
Assert-Check ($fixture.writes -eq 5 -and $fixture.db.Count -eq 4) 'Existing rules from another installation'
$igRuleKey='TEST'
$four.Description='Edited'
$fixture.absent=$true
Invoke-Example Remove
Assert-Check ($fixture.db.Count -eq 1 -and $fixture.db.ContainsKey($four.Name)) 'Keep changed rules on uninstall'
$fixture.absent=$false
$fixture.version='1.2.3.4'
$four.Program='Other.exe'
Invoke-Example Apply -ExpectError
Assert-Check ($fixture.db.Count -eq 1 -and $fixture.db[$four.Name].Program -eq 'Other.exe') 'Keep collisions'
$fixture.version='3.0.0.0'
foreach ($flag in 'failSecond','inactive') {
  $fixture[$flag]=$true
  Invoke-Example Apply -ExpectError
  Assert-Check ($fixture.db.Count -eq 1 -and $fixture.db.ContainsKey($four.Name)) 'Rollback only this operation'
  $fixture[$flag]=$false
}
Invoke-Example Apply
Assert-Check ($fixture.db.Count -eq 3) 'Retry after rollback'
'Firewall sync offline checks passed: '+$fixture.tests
