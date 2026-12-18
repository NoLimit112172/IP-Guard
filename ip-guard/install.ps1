#requires -Version 5.1
[CmdletBinding()]
param(
  [switch]$SkipBrowserPolicy, [switch]$ApplyBrowserPolicy,
  [switch]$ProtectDirectory, [switch]$NoStart,
  [switch]$EnableClaudeFirewall, [switch]$DisableClaudeFirewall,
  [string]$ExpectedSid = ''
)
. (Join-Path $PSScriptRoot 'maintenance.ps1')
. (Join-Path $igRoot 'firewall-task.ps1')
if ($EnableClaudeFirewall -and $DisableClaudeFirewall) { throw '不能同时启用和关闭防火墙维护。' }
if ($SkipBrowserPolicy -and $ApplyBrowserPolicy) { throw '浏览器策略选项不能同时启用。' }
if (!$igAdmin) {
  $argsText = '-ExpectedSid ' + $igIdentity.User.Value
  if ($SkipBrowserPolicy) { $argsText += ' -SkipBrowserPolicy' }
  if ($ApplyBrowserPolicy) { $argsText += ' -ApplyBrowserPolicy' }
  if ($ProtectDirectory) { $argsText += ' -ProtectDirectory' }
  if ($EnableClaudeFirewall) {
    Write-Host '将限制 Claude Desktop 主程序仅连接本机。请先确认 Claude 使用本机回环代理。'
    $argsText += ' -EnableClaudeFirewall'
  }
  if ($DisableClaudeFirewall) { $argsText += ' -DisableClaudeFirewall' }
  if ($NoStart) { $argsText += ' -NoStart' }
  Write-Host '正在请求管理员权限以安装守护任务。'
  if ($ProtectDirectory) { Write-Host '权限保护启用后，修改项目文件需要管理员权限。' }
  $code = Invoke-IgElevated 'install.ps1' $argsText
  if ($code) {
    Write-Warning '安装未完成，请检查 state\install-result.json 和本次启动时间。'
  } else {
    if (!$NoStart) {
      Start-Process -FilePath $igWscript -ArgumentList ('"' + (Join-Path $igRoot 'panel.vbs') + '" -Tray') -WindowStyle Hidden
    }
    Write-Host 'IP-Guard 安装完成。'
    if ($EnableClaudeFirewall) { Write-Host '已启用 Claude IPv4 和 IPv6 防直连维护。请在面板核对防火墙，UDP 需单独配置。' }
    if ($DisableClaudeFirewall) { Write-Host '已关闭本安装的自动补规则任务。' }
  }
  exit $code
}
if ($ExpectedSid -and $igIdentity.User.Value -ne $ExpectedSid) { throw '请用当前登录用户提权，避免把任务安装给其他账号。' }
[void](Get-IgProjectItems)
$stateDir = Join-Path $igRoot 'state'
if (!(Test-Path -LiteralPath $stateDir)) { [void][IO.Directory]::CreateDirectory($stateDir) }
$resultFile = Join-Path $stateDir 'install-result.json'
$result = [ordered]@{ started=(Get-Date).ToString('o'); ok=$false; phase='preflight'; error=''; running=$false; protected=$false; firewallSync=$false; rollback=@() }
function Write-IgResult {
  [IO.File]::WriteAllText($resultFile, ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($true))
}
Write-IgResult
$taskStopped = $false
$taskChanged = $false
$linkCreated = $false
$restorePolicies = $false
$restorePermissions = $false
try {
  foreach ($name in @('guard.ps1','checks.ps1','runtime.ps1','firewall-audit.ps1','firewall-task.ps1','firewall-sync.ps1','dashboard.ps1','panel.vbs','probe-stun.mjs','config.json')) {
    $path = Join-Path $igRoot $name
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw ('缺少程序文件 ' + $name) }
    if ($name -like '*.ps1') {
      $tokens=$null; $errors=$null
      [void][Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
      if ($errors.Count) { throw ('脚本语法错误 ' + $name + ' ' + $errors[0].Message) }
    }
  }
  $cfg = Get-Content -LiteralPath (Join-Path $igRoot 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
  if (!$cfg.probes) { throw '配置中缺少探针。' }
  $oldFirewall = Get-IgFirewallTask
  $result.firewallSync = [bool]($oldFirewall -and $oldFirewall.State -ne 'Disabled')
  $old = Get-IgTask
  $oldXml = if ($old) { Export-ScheduledTask -TaskName $igTask -TaskPath '\' }
  $wasRunning = $old -and $old.State -in @('Running','Queued')
  $oldLink = Get-IgShortcut
  $action = New-ScheduledTaskAction -Execute $igPS -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $igRoot 'guard.ps1') + '"') -WorkingDirectory $igRoot
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $igIdentity.Name
  $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  $principal = New-ScheduledTaskPrincipal -UserId $igIdentity.Name -RunLevel Highest -LogonType Interactive

  $result.phase='stop'
  $taskStopped=$true
  Stop-IgRuntime -Panel
  # Cooperate with an in-place upgrade. V1 may still be loading its STUN file until the service stops.
  $pending=Join-Path $igRoot 'probe-stun.next.mjs'
  if([IO.File]::Exists($pending)){
    if((Get-FileHash -LiteralPath $pending).Hash -ne '2A566542F72A1DCC85955CC762FFA3AC878297F3757003176976ADE576231548'){throw '待更新的探针校验失败'}
    [IO.File]::Replace($pending,(Join-Path $igRoot 'probe-stun.mjs'),[System.Management.Automation.Language.NullString]::Value)
  }
  if ($ProtectDirectory) {
    $result.phase='permissions'
    $restorePermissions = !(Get-IgBackup 'Permissions')
    Protect-IgProject
  }
  $result.protected = [bool](Get-IgBackup 'Permissions')
  if ($ApplyBrowserPolicy) {
    $result.phase='policies'
    $restorePolicies = !(Get-IgBackup 'Policies')
    Enable-IgPolicies
  }
  $result.phase='task'
  Register-ScheduledTask -TaskName $igTask -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
  $taskChanged = $true
  $result.phase='shortcut'
  if (!$oldLink) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($igStartup)
    $shortcut.TargetPath = $igWscript
    $shortcut.Arguments = '"' + (Join-Path $igRoot 'panel.vbs') + '" -Tray'
    $shortcut.WorkingDirectory = $igRoot
    $shortcut.WindowStyle = 7
    $shortcut.Save()
    $linkCreated = $true
  }
  if (!$NoStart) {
    $result.phase='start'
    Start-IgRuntime
    $result.running=$true
  }
  # Ordinary upgrades preserve the selected mode. Never opt a user in implicitly.
  if ($EnableClaudeFirewall -or $DisableClaudeFirewall) {
    $result.phase='firewall'
    if ($EnableClaudeFirewall) { Set-IgFirewallMode Enable } else { Set-IgFirewallMode Disable }
    $result.firewallSync = [bool]$EnableClaudeFirewall
  }
  $result.phase='complete'
  $result.ok=$true
  Write-IgResult
  Write-Host '安装完成。普通权限托盘将在登录时启动。'
} catch {
  $result.ok=$false
  $result.error=$_.Exception.Message
  if ($taskChanged) {
    try {
      Stop-IgRuntime
      if ($oldXml) {
        Register-ScheduledTask -TaskName $igTask -TaskPath '\' -Xml $oldXml -Force | Out-Null
      } else {
        Unregister-ScheduledTask -TaskName $igTask -TaskPath '\' -Confirm:$false
      }
    } catch { $result.rollback += $_.Exception.Message }
  }
  if ($linkCreated) {
    try { if (Get-IgShortcut) { Remove-Item -LiteralPath $igStartup -Force } } catch { $result.rollback += $_.Exception.Message }
  }
  if ($restorePolicies) { try { Restore-IgPolicies } catch { $result.rollback += $_.Exception.Message } }
  if ($restorePermissions) { try { Restore-IgProject } catch { $result.rollback += $_.Exception.Message } }
  if ($taskStopped -and $wasRunning) {
    try { Start-IgRuntime; $result.running=$true } catch { $result.rollback += $_.Exception.Message }
  }
  Write-IgResult
  Write-Warning $result.error
  exit 1
}
exit 0

