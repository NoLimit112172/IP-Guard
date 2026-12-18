#requires -Version 5.1
[CmdletBinding()]
param([switch]$Restart, [switch]$Unblock)
$ErrorActionPreference = 'Stop'
$igRoot = $PSScriptRoot
$igTask = 'IP-Guard-Claude-OpenAI'
$igPS = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$igWscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
$igIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$igAdmin = ([Security.Principal.WindowsPrincipal]$igIdentity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$igStartup = Join-Path ([Environment]::GetFolderPath('Startup')) 'IP-GUARD 托盘.lnk'
$igRegistry = 'HKLM:\SOFTWARE\IP-Guard\' + [BitConverter]::ToString(
  [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($igRoot.ToLowerInvariant()))
).Replace('-', '')

function Invoke-IgElevated([string]$file, [string]$options) {
  $cmd = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $igRoot $file) + '" ' + $options
  $p = Start-Process -FilePath $igPS -Verb RunAs -ArgumentList $cmd -WindowStyle Hidden -Wait -PassThru
  return $p.ExitCode
}

# Refuse to touch other applications, linked files or a drive root.
function Get-IgProjectItems {
  if ($igRoot -notmatch '^[A-Za-z]:\\.' -or $igRoot -eq [IO.Path]::GetPathRoot($igRoot)) {
    throw '请从独立的本地应用目录安装。'
  }
  $dir = Get-Item -LiteralPath $igRoot -Force
  for ($p=$dir; $p; $p=$p.Parent) {
    if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ('路径包含重解析点，已停止操作 ' + $p.FullName) }
  }
  $allowed = @(
    'guard.ps1','dashboard.ps1','install.ps1','uninstall.ps1','maintenance.ps1','runtime.ps1','checks.ps1',
    'firewall-audit.ps1','firewall-sync.ps1','firewall-task.ps1','install-firewall.cmd','config.json','guard.vbs','panel.vbs','probe-stun.mjs','probe-stun.next.mjs','README.md',
    'status.cmd','unblock.cmd','check.cmd','install.cmd','uninstall.cmd','启动面板.cmd','面板.cmd','自检.cmd',
    '快速开始-同学版.txt','dashboard.fancy.bak.ps1','dashboard.textbox.bak.ps1','docs\panel.png','dist\ip-guard-share.zip'
  )
  $known = @('docs','dist','tests','state')
  $queue = [System.Collections.Generic.Queue[object]]::new()
  $queue.Enqueue($dir)
  $dir
  while ($queue.Count -gt 0) {
    $folder = $queue.Dequeue()
    foreach ($item in Get-ChildItem -LiteralPath $folder.FullName -Force) {
      $path = $item.FullName.Substring($igRoot.Length+1)
      if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType) {
        throw ('发现链接，已停止操作 ' + $path)
      }
      if ($item.PSIsContainer) {
        if ($path -notin $known) { throw ('发现非项目目录，已停止操作 ' + $path) }
        $queue.Enqueue($item)
      } elseif ($path -notin $allowed -and $path -notmatch '^tests\\[\w.-]+\.test\.(ps1|mjs)$' -and
        $path -notmatch '^state\\(guard\.log(\.1)?|hosts\.backup|panel-off\.txt|(?:state|heartbeat|firewall|install-result|probe-[a-z0-9]+|audit-[a-z0-9]+)\.json(?:\.(?:[a-f0-9-]{32,36}\.)?tmp)?)$') {
        throw ('发现非项目文件，已停止操作 ' + $path)
      }
      $item
    }
  }
}

function Get-IgTask {
  $task = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $igTask }
  if (!$task) { return }
  $action = @($task.Actions)[0]
  $hostName = [IO.Path]::GetFileName($action.Execute)
  $file = [regex]::Escape((Join-Path $igRoot 'guard.ps1'))
  $vbs  = [regex]::Escape((Join-Path $igRoot 'guard.vbs'))
  $ours = ($hostName -eq 'wscript.exe' -and $action.Arguments -match ('^\s*"?' + $vbs + '"?\s*$')) -or
          ($hostName -eq 'powershell.exe' -and $action.Arguments -match ('(^|\s)-File\s+"?' + $file + '"?\s*$'))
  if (@($task.Actions).Count -ne 1 -or !$ours) { throw '已有其他安装使用同名任务，未做更改。' }
  return $task
}

function Get-IgShortcut {
  if (Test-Path -LiteralPath $igStartup) {
    $item = Get-Item -LiteralPath $igStartup -Force
    if ($item.LinkType -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw '启动项为链接，未改动。' }
    $sc = (New-Object -ComObject WScript.Shell).CreateShortcut($igStartup)
    if ([IO.Path]::GetFileName($sc.TargetPath) -ne 'wscript.exe' -or $sc.Arguments -ne ('"' + (Join-Path $igRoot 'panel.vbs') + '" -Tray')) {
      throw '已有其他安装使用同名托盘启动项，未做更改。'
    }
    return $sc
  }
}

function Stop-IgRuntime([switch]$Panel) {
  $task = Get-IgTask
  if ($task -and $task.State -in @('Running','Queued')) {
    Stop-ScheduledTask -InputObject $task
    Start-Sleep -Milliseconds 500
  }
  $base = [regex]::Escape($igRoot + '\')
  $scripts = if ($Panel) { '(?:guard|dashboard|firewall-audit)' } else { '(?:guard|firewall-audit)' }
  $vbs = if ($Panel) { '(?:guard|panel)' } else { 'guard' }
  $psPattern = '^\s*(?:"[^"]*powershell(?:\.exe)?"|\S*powershell(?:\.exe)?)\s+(?:(?:-NoLogo|-NoProfile|-NonInteractive|-STA|-ExecutionPolicy\s+Bypass|-WindowStyle\s+Hidden)\s+)*-File\s+"?' + $base + $scripts + '\.ps1"?(?:\s|$)'
  $vbsPattern = '^\s*(?:"[^"]*wscript(?:\.exe)?"|\S*wscript(?:\.exe)?)\s+"?' + $base + $vbs + '\.vbs"?(?:\s|$)'
  foreach ($proc in Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='wscript.exe'") {
    if ($proc.ProcessId -eq $PID -or !$proc.CommandLine) { continue }
    if ($proc.CommandLine -notmatch $psPattern -and $proc.CommandLine -notmatch $vbsPattern) { continue }
    $live = Get-Process -Id $proc.ProcessId -ErrorAction SilentlyContinue
    if ($live -and $live.StartTime -and [math]::Abs(($live.StartTime-$proc.CreationDate).TotalSeconds) -lt 1) {
      if ($live.HasExited) { continue }
      Stop-Process -InputObject $live -Force -ErrorAction Stop
      if (!$live.WaitForExit(5000)) { throw '旧守护程序仍在运行。' }
    }
  }
}

function Start-IgRuntime {
  $task = Get-IgTask
  if (!$task) { throw '找不到此目录对应的计划任务。' }
  $heartbeat = Join-Path $igRoot 'state\heartbeat.json'
  $started = [datetime]::UtcNow
  Start-ScheduledTask -InputObject $task
  for ($i=0; $i -lt 24; $i++) {
    Start-Sleep -Milliseconds 500
    if ([IO.File]::GetLastWriteTimeUtc($heartbeat) -lt $started) { continue }
    try {
      $beat = [IO.File]::ReadAllText($heartbeat) | ConvertFrom-Json
      if ($beat.version -eq '2.2.0' -and $beat.pid -and (Get-IgTask).State -eq 'Running') { return }
    } catch { continue }
  }
  throw '未收到新的守护心跳，请检查计划任务和日志。'
}

function Get-IgBackup([string]$key) {
  if (!(Test-Path -LiteralPath $igRegistry)) { return }
  $data = (Get-Item -LiteralPath $igRegistry).GetValue($key)
  if ($data) { return ($data | ConvertFrom-Json) }
}

function Set-IgBackup([string]$key, $value) {
  if (!(Test-Path -LiteralPath $igRegistry)) { New-Item -Path $igRegistry -Force | Out-Null }
  New-ItemProperty -LiteralPath $igRegistry -Name $key -PropertyType String -Value (ConvertTo-Json -InputObject $value -Depth 6 -Compress) -Force | Out-Null
}

function Clear-IgBackup([string]$key) {
  if (Test-Path -LiteralPath $igRegistry) {
    Remove-ItemProperty -LiteralPath $igRegistry -Name $key -ErrorAction SilentlyContinue
  }
}

function Protect-IgProject {
  $items = @(Get-IgProjectItems)
  if (Get-IgBackup 'Permissions') { return }
  $scope = [Security.AccessControl.AccessControlSections]::Access
  $records = foreach ($item in $items) {
    $acl = Get-Acl -LiteralPath $item.FullName
    [pscustomobject]@{
      relative=$item.FullName.Substring($igRoot.Length)
      sddl=$acl.GetSecurityDescriptorSddlForm($scope)
    }
  }
  Set-IgBackup 'Permissions' @($records)
  # Preserve owners. OWNER RIGHTS limits implicit DACL editing through a non-elevated token.
  foreach ($item in ($items | Sort-Object { $_.FullName.Length } -Descending)) {
    $acl = Get-Acl -LiteralPath $item.FullName
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($ace in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($ace) }
    $inherit = if ($item.PSIsContainer) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    foreach ($entry in @(
      @{sid='S-1-5-18';rights='FullControl'}, @{sid='S-1-5-32-544';rights='FullControl'},
      @{sid=$igIdentity.User.Value;rights='ReadAndExecute'}, @{sid='S-1-3-4';rights='ReadPermissions'}
    )) {
      $sid = [Security.Principal.SecurityIdentifier]::new($entry.sid)
      $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,$entry.rights,$inherit,'None','Allow'))
    }
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
  }
}

function Restore-IgProject {
  $records = @(Get-IgBackup 'Permissions')
  if (!$records.Count) { return }
  $items = @(Get-IgProjectItems)
  foreach ($item in $items) {
    $relative = $item.FullName.Substring($igRoot.Length)
    $record = $records | Where-Object { $_.relative -eq $relative } | Select-Object -First 1
    if (!$record) { continue }
    $acl = Get-Acl -LiteralPath $item.FullName
    $acl.SetSecurityDescriptorSddlForm($record.sddl,[Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
  }
  Clear-IgBackup 'Permissions'
}

function Get-IgPolicies {
  foreach ($key in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
    [pscustomobject]@{ path=$key; name='WebRtcIPHandlingPolicy'; kind='String'; value='disable_non_proxied_udp' }
    [pscustomobject]@{ path=$key; name='DnsOverHttpsMode'; kind='String'; value='off' }
    [pscustomobject]@{ path=$key; name='BuiltInDnsClientEnabled'; kind='DWord'; value=0 }
  }
}

function Enable-IgPolicies {
  if (Get-IgBackup 'Policies') { Write-Warning '已有策略备份，本次保留现有策略。'; return }
  $changes = @()
  foreach ($p in Get-IgPolicies) {
    $key = if (Test-Path -LiteralPath $p.path) { Get-Item -LiteralPath $p.path }
    $exists = [bool]($key -and $p.name -in $key.GetValueNames())
    $kind = $null
    $value = $null
    if ($exists) {
      $kind = [string]$key.GetValueKind($p.name)
      if ($kind -notin @('String','DWord')) { throw ('无法安全备份策略 ' + $p.name) }
      $value = $key.GetValue($p.name)
      if ($kind -eq $p.kind -and $value -eq $p.value) { continue }
    }
    $changes += [pscustomobject]@{ path=$p.path; name=$p.name; exists=$exists; oldKind=$kind; oldValue=$value }
  }
  if (!$changes.Count) { return }
  Set-IgBackup 'Policies' $changes
  foreach ($p in Get-IgPolicies) {
    if (!($changes | Where-Object { $_.path -eq $p.path -and $_.name -eq $p.name })) { continue }
    if (!(Test-Path -LiteralPath $p.path)) { New-Item -Path $p.path -Force | Out-Null }
    New-ItemProperty -LiteralPath $p.path -Name $p.name -PropertyType $p.kind -Value $p.value -Force | Out-Null
  }
}

function Restore-IgPolicies {
  $changes = @(Get-IgBackup 'Policies')
  if (!$changes.Count) { return }
  foreach ($p in Get-IgPolicies) {
    $change = $changes | Where-Object { $_.path -eq $p.path -and $_.name -eq $p.name } | Select-Object -First 1
    if (!$change -or !(Test-Path -LiteralPath $p.path)) { continue }
    $key = Get-Item -LiteralPath $p.path
    if ($p.name -notin $key.GetValueNames() -or [string]$key.GetValueKind($p.name) -ne $p.kind -or $key.GetValue($p.name) -cne $p.value) {
      Write-Warning ('策略已被另行修改，保留现状 ' + $p.name)
      continue
    }
    if ($change.exists) {
      New-ItemProperty -LiteralPath $p.path -Name $p.name -PropertyType $change.oldKind -Value $change.oldValue -Force | Out-Null
    } else {
      Remove-ItemProperty -LiteralPath $p.path -Name $p.name
    }
  }
  Clear-IgBackup 'Policies'
}

if ($MyInvocation.InvocationName -ne '.') {
  if ($Restart -eq $Unblock) { throw '请使用 -Restart 或 -Unblock。' }
  if (!$igAdmin) {
    $flag = if ($Restart) { '-Restart' } else { '-Unblock' }
    $code = Invoke-IgElevated 'maintenance.ps1' $flag
    exit $code
  }
  [void](Get-IgProjectItems)
  if ($Restart) {
    if (!(Get-IgTask)) { throw '未安装本目录的守护任务。' }
    Stop-IgRuntime
    Start-IgRuntime
    exit 0
  }
  & $igPS -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $igRoot 'guard.ps1') -Unblock
  exit $LASTEXITCODE
}

