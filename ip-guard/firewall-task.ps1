#requires -Version 5.1
# Dot-source from the elevated installer. The monitor and manual probes remain read-only.
$igFirewallName = 'IP-Guard-Claude-Firewall'
$igFirewallScript = Join-Path $igRoot 'firewall-sync.ps1'
$igFirewallArgs = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $igFirewallScript + '" -Apply'

function Get-IgFirewallTask {
  $item = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $igFirewallName }
  if (!$item) { return }
  $action = @($item.Actions)[0]
  $owner = $item.Principal.UserId
  $ours = $owner -in @($igIdentity.User.Value,$igIdentity.Name)
  if (!$ours -and $owner) {
    try { $ours = ([Security.Principal.NTAccount]::new($owner).Translate([Security.Principal.SecurityIdentifier]).Value -eq $igIdentity.User.Value) }
    catch { $ours = $false }
  }
  if (!$ours -or @($item.Actions).Count -ne 1 -or $action.Execute -ne $igPS -or
      $action.WorkingDirectory -ne $igRoot -or $action.Arguments -ne $igFirewallArgs) {
    throw '同名防火墙任务属于其他目录或账号，已保留。请检查任务计划程序。'
  }
  return $item
}

function New-IgFirewallTaskXml {
  $sid = $igIdentity.User.Value
  $hostExe = [Security.SecurityElement]::Escape($igPS)
  $folder = [Security.SecurityElement]::Escape($igRoot)
  $arguments = [Security.SecurityElement]::Escape($igFirewallArgs)
  $start = (Get-Date).AddMinutes(5).ToString('yyyy-MM-ddTHH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
  # AppX's event may lack a family name. Treat it only as a wakeup.
  # The worker looks up the installed package itself, never runs event data.
  $channel = 'Microsoft-Windows-AppXDeploymentServer/Operational'
  $xpath = "*[System[Provider[@Name='Microsoft-Windows-AppXDeployment-Server'] and (EventID=613)]]"
  $query = [Security.SecurityElement]::Escape("<QueryList><Query Id='0' Path='$channel'><Select Path='$channel'>$xpath</Select></Query></QueryList>")
  return @"
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <RegistrationInfo><Description>IP-Guard · 为已安装的 Claude Desktop 补齐非回环 IPv4 和 IPv6 出站阻断规则。</Description></RegistrationInfo>
 <Triggers>
  <EventTrigger><Enabled>true</Enabled><Subscription>$query</Subscription><Delay>PT2S</Delay></EventTrigger>
  <LogonTrigger><Enabled>true</Enabled><UserId>$sid</UserId></LogonTrigger>
  <TimeTrigger>
   <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
   <StartBoundary>$start</StartBoundary><Enabled>true</Enabled>
  </TimeTrigger>
 </Triggers>
 <Principals><Principal id="Owner"><UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
 <Settings>
  <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
  <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
  <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
  <StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
  <AllowStartOnDemand>true</AllowStartOnDemand><Enabled>false</Enabled><Hidden>false</Hidden>
  <WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
 </Settings>
 <Actions Context="Owner"><Exec><Command>$hostExe</Command><Arguments>$arguments</Arguments><WorkingDirectory>$folder</WorkingDirectory></Exec></Actions>
</Task>
"@
}

function Invoke-IgFirewallWorker([ValidateSet('Apply','Remove')][string]$Mode) {
  $arg = '-' + $Mode
  $lines = & $igPS -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $igFirewallScript $arg
  if ($LASTEXITCODE -ne 0) { throw ('防火墙操作失败，请检查权限和现有规则。' + ($lines -join ' ')) }
  $lines | ForEach-Object { Write-Host $_ }
}

function Suspend-IgFirewallTask($Task) {
  if ($Task.State -ne 'Disabled') { Disable-ScheduledTask -InputObject $Task | Out-Null }
  # Let an in-flight update finish. Do not kill a worker halfway through a pair.
  for ($i=0; $i -lt 45; $i++) {
    if ((Get-IgFirewallTask).State -notin @('Running','Queued')) { return }
    Start-Sleep -Seconds 1
  }
  throw '防火墙维护任务仍在运行，请稍后重试。'
}

function Set-IgFirewallMode([ValidateSet('Enable','Disable')][string]$Mode) {
  $existing = Get-IgFirewallTask
  if (!$existing -and $Mode -eq 'Disable') {
    # The user may have removed the task manually. Ownership is verified by the worker.
    Invoke-IgFirewallWorker Remove
    return
  }
  $created = $false
  $applied = $false
  $restore = $existing -and $existing.State -ne 'Disabled'
  try {
    if ($existing) {
      Suspend-IgFirewallTask $existing
    } else {
      # Register disabled so a simultaneous package event cannot race the first check.
      $definition = New-IgFirewallTaskXml
      Register-ScheduledTask -TaskPath '\' -TaskName $igFirewallName -Xml $definition | Out-Null
      $created = $true
    }
    if ($Mode -eq 'Enable') {
      Invoke-IgFirewallWorker Apply
      $applied = $true
      Enable-ScheduledTask -TaskPath '\' -TaskName $igFirewallName | Out-Null
    } else {
      Invoke-IgFirewallWorker Remove
      Unregister-ScheduledTask -TaskName $igFirewallName -TaskPath '\' -Confirm:$false
    }
  } catch {
    if ($created) {
      if ($applied) { Invoke-IgFirewallWorker Remove }
      Unregister-ScheduledTask -TaskName $igFirewallName -TaskPath '\' -Confirm:$false
    } elseif ($restore) {
      Enable-ScheduledTask -TaskPath '\' -TaskName $igFirewallName | Out-Null
    }
    throw
  }
}
