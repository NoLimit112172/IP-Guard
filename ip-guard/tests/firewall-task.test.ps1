#requires -Version 5.1
# All scheduled-task operations and worker calls use in-memory doubles.
$ErrorActionPreference='Stop'
$base=Split-Path -Parent $PSScriptRoot
$igRoot='C:\Example & Test\IP-Guard'
$igPS='powershell.exe'
$igIdentity=@{User=@{Value='S-1-5-18'};Name='fixture'}
. (Join-Path $base 'firewall-task.ps1')
$fixture=@{task=$null;calls=@();count=0;fault=''}
function Assert-Fixture([bool]$ok,[string]$label) {
  if (!$ok) { throw ('Firewall installer regression: '+$label) }
  $fixture.count++
}
function Get-ScheduledTask($TaskPath) { return $fixture.task }
function Register-ScheduledTask($TaskName,$TaskPath,$Xml) {
  if ($fixture.task -or $TaskName -ne $igFirewallName -or $TaskPath -ne '\') { throw 'Conflict' }
  [xml]$tree=$Xml
  if ($tree.Task.Settings.Enabled -ne 'false') { throw 'Initial task was not suspended' }
  $a=$tree.Task.Actions.Exec
  $fixture.task=[pscustomobject]@{
    Principal=@{UserId=$tree.Task.Principals.Principal.UserId}
    TaskName=$TaskName;State='Disabled'
    Actions=@(@{Execute=$a.Command;WorkingDirectory=$a.WorkingDirectory;Arguments=$a.Arguments})
  }
}
function Enable-ScheduledTask($TaskName,$TaskPath) {
  if ($fixture.fault -eq 'Enable') { throw 'Enable' }
  $fixture.task.State='Ready'
}
function Disable-ScheduledTask($InputObject) { $InputObject.State='Disabled' }
function Unregister-ScheduledTask($TaskName,$TaskPath,$Confirm) {
  if ($fixture.task.State -ne 'Disabled') { throw 'Still active' }
  $fixture.task=$null
}
function Invoke-IgFirewallWorker($Mode) {
  if ((!$fixture.task -and $Mode -ne 'Remove') -or ($fixture.task -and $fixture.task.State -ne 'Disabled')) {throw 'Task raced maintenance'}
  $fixture.calls+=$Mode
  if ($fixture.fault -eq $Mode) {throw $Mode}
}
[xml]$doc=New-IgFirewallTaskXml
$t=$doc.Task.Triggers
Assert-Fixture ($t.EventTrigger.Subscription -match 'AppXDeploymentServer/Operational' -and $t.EventTrigger.Subscription -match 'EventID=613') 'deployment trigger'
Assert-Fixture ($t.TimeTrigger.Repetition.Interval -eq 'PT5M' -and !$t.TimeTrigger.Repetition.Duration) 'recurring fallback'
Assert-Fixture ($t.LogonTrigger.UserId -eq $igIdentity.User.Value -and $doc.Task.Principals.Principal.LogonType -eq 'InteractiveToken') 'interactive user'
Assert-Fixture ($doc.Task.Actions.Exec.WorkingDirectory -eq $igRoot -and $doc.Task.Actions.Exec.Arguments -eq $igFirewallArgs -and $igFirewallArgs.EndsWith(' -Apply')) 'action and XML escaping'
Assert-Fixture ($doc.Task.Settings.MultipleInstancesPolicy -eq 'IgnoreNew' -and $doc.Task.Settings.DisallowStartIfOnBatteries -eq 'false') 'task policy'
Assert-Fixture (!$fixture.task -and !$fixture.calls.Count) 'loading is read-only'
Set-IgFirewallMode Disable
Assert-Fixture (!$fixture.task -and ($fixture.calls -join ',') -eq 'Remove') 'clean up after manual task deletion'
$fixture.calls=@()
Set-IgFirewallMode Enable
Assert-Fixture ((Get-IgFirewallTask).State -eq 'Ready' -and ($fixture.calls -join ',') -eq 'Apply') 'install'
$first=$fixture.task
Set-IgFirewallMode Enable
Assert-Fixture ($fixture.task -eq $first -and $fixture.calls.Count -eq 2) 'upgrade in place'
foreach ($bad in 'path','owner','actions') {
  $original=$fixture.task.Actions
  if ($bad -eq 'path') { $fixture.task.Actions[0].WorkingDirectory='other' }
  if ($bad -eq 'owner') { $fixture.task.Principal.UserId=$null }
  if ($bad -eq 'actions') { $fixture.task.Actions+=@{Execute='other'} }
  $refused=$false
  try { Set-IgFirewallMode Disable } catch { $refused=$true }
  Assert-Fixture ($refused -and $fixture.task -eq $first -and $fixture.calls.Count -eq 2) ('foreign '+$bad)
  $fixture.task.Actions=$original
  $fixture.task.Actions[0].WorkingDirectory=$igRoot
  $fixture.task.Principal.UserId=$igIdentity.User.Value
}
$fixture.fault='Remove'
try { Set-IgFirewallMode Disable } catch { if ($_.Exception.Message -ne 'Remove') {throw} }
Assert-Fixture ($fixture.task.State -eq 'Ready' -and $fixture.calls[-1] -eq 'Remove') 'retryable removal'
$fixture.fault=''
Set-IgFirewallMode Disable
Assert-Fixture (!$fixture.task -and $fixture.calls[-1] -eq 'Remove') 'uninstall'
foreach ($fault in 'Apply','Enable') {
  $fixture.calls=@();$fixture.fault=$fault
  try { Set-IgFirewallMode Enable } catch { if ($_.Exception.Message -ne $fault) {throw} }
  $want=if ($fault -eq 'Enable') {'Apply,Remove'} else {'Apply'}
  Assert-Fixture (!$fixture.task -and ($fixture.calls -join ',') -eq $want) ('rollback '+$fault)
}
'Firewall task offline checks passed: '+$fixture.count
