#requires -Version 5.1
[CmdletBinding()]
param([string]$ExpectedSid = '')
. (Join-Path $PSScriptRoot 'maintenance.ps1')
. (Join-Path $igRoot 'firewall-task.ps1')
if (!$igAdmin) {
  $code = Invoke-IgElevated 'uninstall.ps1' ('-ExpectedSid ' + $igIdentity.User.Value)
  if ($code) { Write-Warning '卸载未完成。请检查目录、任务、hosts 及防火墙权限。' }
  else { Write-Host '守护已卸载，文件和历史记录保留。' }
  exit $code
}
if ($ExpectedSid -and $igIdentity.User.Value -ne $ExpectedSid) { throw '请使用当前登录用户提权。' }
[void](Get-IgProjectItems)
$task = Get-IgTask
$firewallTask = Get-IgFirewallTask
$cleanupFirewall = [bool]$firewallTask
$previousFile = Join-Path $igRoot 'state\install-result.json'
if (!$cleanupFirewall -and [IO.File]::Exists($previousFile)) {
  try {
    $previous = [IO.File]::ReadAllText($previousFile) | ConvertFrom-Json
    $cleanupFirewall = $true.Equals($previous.firewallSync)
  } catch { Write-Warning '未能读取上次安装记录。可在原目录使用 -DisableClaudeFirewall 清理本安装规则。' }
}
$link = Get-IgShortcut
$wasRunning = $task -and $task.State -in @('Running','Queued')
try {
  Stop-IgRuntime -Panel
  & $igPS -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $igRoot 'guard.ps1') -Unblock
  if ($LASTEXITCODE -ne 0) { throw '解除本项目 hosts 条目失败。' }
  if ($cleanupFirewall) { Set-IgFirewallMode Disable }
  if ($task) { Unregister-ScheduledTask -TaskName $igTask -TaskPath '\' -Confirm:$false }
} catch {
  if ($wasRunning -and (Get-IgTask)) { Start-IgRuntime }
  throw
}
if ($link) { Remove-Item -LiteralPath $igStartup -Force }
Restore-IgPolicies
Restore-IgProject
if (Test-Path -LiteralPath $igRegistry) {
  $key = Get-Item -LiteralPath $igRegistry
  if (!$key.ValueCount -and !$key.SubKeyCount) { Remove-Item -LiteralPath $igRegistry }
}
Write-Host '守护已卸载。未备份或已被其他软件修改的浏览器策略已保留。'
exit 0
