# IP-Guard 2.1. Functions that can change the system are only invoked by the controller.
function Write-GuardJson($path,$value) {
  $tmp=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
  try {
    [IO.File]::WriteAllText($tmp,($value | ConvertTo-Json -Depth 12 -Compress),[Text.UTF8Encoding]::new($true))
    for($tryNo=0;$tryNo -le 5;$tryNo++){
      try{
        if([IO.File]::Exists($path)){
          [IO.File]::Replace($tmp,$path,[System.Management.Automation.Language.NullString]::Value)
        }else{[IO.File]::Move($tmp,$path)}
        return
      }catch [IO.IOException]{if($tryNo -eq 5){throw};Start-Sleep -Milliseconds 40}
    }
  } finally {if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
}
function Write-Log([string]$msg,[string]$level='INFO') {
  if($script:Preview){return}
  $line=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' ['+$level+'] '+($msg -replace '[\r\n]+',' ')
  try{
    if([IO.File]::Exists($script:LogFile) -and [IO.FileInfo]::new($script:LogFile).Length -gt 4MB){
      Move-Item -LiteralPath $script:LogFile -Destination ($script:LogFile+'.1') -Force
    }
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
  }catch{Write-Warning 'IP-Guard 无法写入日志'}
}
function Read-GuardJson($path) {
  for($i=0;$i -lt 5;$i++){
    if(![IO.File]::Exists($path)){return}
    try{
      $fs=[IO.File]::Open($path,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
      try{
        $sr=[IO.StreamReader]::new($fs,[Text.Encoding]::UTF8,$true)
        try{$data=$sr.ReadToEnd()}finally{$sr.Dispose()}
      }finally{$fs.Dispose()}
      return ($data | ConvertFrom-Json -ErrorAction Stop)
    }catch [IO.IOException]{if($i -eq 4){throw};Start-Sleep -Milliseconds 30}
  }
}
function Get-GuardState {
  # The on-disk state format remains compatible with 2.0.
  $s=@{version='2.0';blocked=$false;manual=$false;since='';reasons=@();okStreak=0;failStreak=0;lastCheck='';lastVerdictOk=$false;lastProblems=@();warnings=@();probes=@();dns=$null;webrtc=$null;verdict='unknown';enforcement='clear';enforcementError='';lastVerified='';firewall=$null;route='';lastAttempt='';lastComplete=''}
  try {
    $j=Read-GuardJson $script:StateFile
    if($null -ne $j) {
      if($j.blocked -isnot [bool]){throw '无效状态'}
      foreach($p in $j.PSObject.Properties){$s[$p.Name]=$p.Value}
      if($j.version -ne '2.0'){
        $s.okStreak=0;$s.failStreak=0;$s.verdict='unknown';$s.lastVerdictOk=$false
        if($s.blocked){$s.enforcement='pending'}
      }
    }
  }catch{
    $s.verdict='unknown';$s.warnings=@('STATE_UNKNOWN: 状态文件读取失败')
    $s.enforcement='error';$s.enforcementError='状态读取失败'
  }
  $s.version='2.0'
  return $s
}
function Save-GuardState($s){
  if(!$script:Preview){Write-GuardJson $script:StateFile $s}
}
function Get-ManagedSection {
  $b=New-Object System.Collections.Generic.List[string]
  $b.Add('# >>> IP-GUARD BEGIN (managed by ip-guard) >>>')
  foreach($d in @(@($script:Cfg.domains.openai)+@($script:Cfg.domains.anthropic) | Sort-Object -Unique)){
    if($d -notmatch '^[A-Za-z0-9.-]+$'){throw '域名清单格式有误'}
    $b.Add('0.0.0.0 '+$d);$b.Add('::1 '+$d)
  }
  if($b.Count -lt 2){throw '封禁域名为空'}
  $b.Add('# <<< IP-GUARD END <<<')
  return ($b -join [Environment]::NewLine)
}
function Get-HostsInfo {
  $path=$script:HostsPath
  $t=''
  if([IO.File]::Exists($path)){
    if([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint){throw '拒绝更改重解析点'}
    $bytes=[IO.File]::ReadAllBytes($path)
    # Keep unrelated bytes including a pre-existing BOM untouched.
    $t=[Text.Encoding]::GetEncoding(28591).GetString($bytes)
  }
  $regex='(?ms)^# >>> IP-GUARD BEGIN[^\r\n]*\r?\n.*?^# <<< IP-GUARD END <<<[ \t]*(?:\r?\n|\z)'
  $hits=[regex]::Matches($t,$regex)
  $clean=[regex]::Replace($t,$regex,'')
  if($clean -match '# >>> IP-GUARD BEGIN|# <<< IP-GUARD END <<<'){throw 'hosts 管理段不完整，已保留原文件'}
  $valid=($hits.Count -eq 1 -and ($hits[0].Value.TrimEnd() -replace '\r','') -ceq ((Get-ManagedSection) -replace '\r',''))
  return @{present=($hits.Count -gt 0);valid=$valid;clean=$clean;old=$t}
}
function Set-HostsState([bool]$block) {
  if($script:Preview){return}
  $i=Get-HostsInfo
  if(($block -and $i.valid) -or (!$block -and !$i.present)){return}
  $t=$i.clean
  if($block){
    if($t.Length -and !$t.EndsWith([string][char]10)){$t+=[Environment]::NewLine}
    $t+=(Get-ManagedSection)+[Environment]::NewLine
  }
  $path=$script:HostsPath
  $bak=Join-Path $script:StateDir 'hosts.backup'
  if([IO.File]::Exists($path) -and ![IO.File]::Exists($bak)){[IO.File]::Copy($path,$bak,$false)}
  $encoding=[Text.Encoding]::GetEncoding(28591)
  $payload=$encoding.GetBytes($t)
  $file=[IO.File]::Open($path,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::Read)
  try {
    $actual=[byte[]]::new([int]$file.Length)
    if($file.Read($actual,0,$actual.Length) -ne $actual.Length -or $encoding.GetString($actual) -cne $i.old){throw 'hosts 有并发修改，将重试'}
    $file.Position=0
    try{$file.Write($payload,0,$payload.Length);$file.SetLength($payload.Length);$file.Flush($true)}
    catch{$file.Position=0;$file.Write($actual,0,$actual.Length);$file.SetLength($actual.Length);throw}
  }finally{$file.Dispose()}
  $after=Get-HostsInfo
  if(($block -and !$after.valid) -or (!$block -and $after.present)){throw 'hosts 回读不一致'}
}
function Stop-GuardProcesses {
  if($script:Preview -or $NoKill){return}
  $names=@($script:Cfg.block.killProcesses | Select-Object -Unique)
  if($KillNames){$names=@($KillNames -split ',')}
  if(!$names.Count){return}
  foreach($n in $names){if($n -notmatch '^[a-zA-Z0-9_.-]+$'){throw '进程名格式错误'}}
  $procs=@(Get-Process -Name $names -ErrorAction SilentlyContinue | Sort-Object Id -Unique)
  if(!$procs.Count){return}
  foreach($p in $procs){try{[void]$p.CloseMainWindow()}catch{}}
  Start-Sleep -Milliseconds ([Math]::Min(3000,[int]$script:Cfg.block.killGraceMs))
  $count=0
  foreach($p in $procs){
    try{if(!$p.HasExited){$p.Kill();$count++}}catch{}
  }
  if($count){Write-Log ('KILL: 结束进程数 '+$count) 'WARN'}
  foreach($p in $procs){if(!$p.HasExited -and !$p.WaitForExit(300)){throw '目标进程仍在运行'}}
}
function Send-GuardNotification([string]$kind){
  if($script:Preview -or !$script:Cfg.notify.enabled){return}
  try {
    $a='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$script:Root+'\guard.ps1" -Toast -Title IP-Guard -Text '+$kind
    Start-Process -FilePath "$PSHOME\powershell.exe" -WindowStyle Hidden -ArgumentList $a | Out-Null
  }catch{Write-Log '通知未发送' 'WARN'}
}
function Sync-Enforcement($s,[bool]$desired,[string]$origin) {
  if($script:Preview){return}
  $errors=@()
  try{Set-HostsState $desired}catch{$errors+=('hosts: '+$_.Exception.Message)}
  if($desired){try{Stop-GuardProcesses}catch{$errors+=$_.Exception.Message}}
  if($errors.Count){
    $s.enforcement='error';$s.enforcementError=$errors -join ' / '
    $s.blocked=$true;$s.pendingClear=(!$desired);$s.okStreak=0
    Write-Log ('ACTION_ERROR '+$origin+' '+$s.enforcementError) 'ERROR'
    return
  }
  $s.enforcementError='';$s.pendingClear=$false;$s.blocked=$desired
  if($desired){$s.enforcement='blocked'}else{
    $s.enforcement='clear';$s.since='';$s.reasons=@();$s.okStreak=0;$s.manual=$false
  }
}
function Set-GuardBlock($s,[bool]$block,[string]$origin) {
  if($script:Preview){return}
  if($block -and !$s.blocked){
    # Discard workers started before a watchdog block.
    $s.actionId=[guid]::NewGuid().ToString('N')
    $s.okStreak=0
  }
  $s.recoveryGoal=if($block){(Get-RecoveryPolicy $s).goal}else{0}
  $s.enforcement='pending'
  $s.pendingClear=(!$block)
  if($block){
    $s.blocked=$true
    if(!$s.since){$s.since=(Get-Date).ToString('o')}
  }
  try{Save-GuardState $s}catch{Write-Log '状态写入失败' 'ERROR';if(!$block){throw}}
  Sync-Enforcement $s $block $origin
  Save-GuardState $s
  if($s.enforcement -eq 'error'){Send-GuardNotification 'error';return}
  if($block){
    Write-Log ('BLOCK: '+$origin+' '+($s.reasons -join ' | ')) 'ERROR'
    Send-GuardNotification 'blocked'
    if($script:Cfg.panic.disconnectAdapters -and !$script:Preview){
      foreach($n in @($script:Cfg.panic.adapterNames)){
        if($n -and $n -notmatch '[*?\[\]]'){
          try{Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction Stop}catch{Write-Log '网卡操作失败' 'ERROR'}
        }
      }
    }
  }else{Write-Log ('UNBLOCK: '+$origin);Send-GuardNotification 'clear'}
}
function Get-AgeSeconds($ts){
  if(!$ts){return 1e9}
  try{return ((Get-Date)-[datetime]::Parse([string]$ts)).TotalSeconds}catch{return 1e9}
}
function Test-AvailabilityBlock($s){
  if($s.manual -or @($s.reasons).Count -eq 0){return $false}
  foreach($r in @($s.reasons)){
    if($r -notmatch '^(CLAUDE_UNREACHABLE|STALE|TUNNEL_DOWN):'){return $false}
  }
  return $true
}
function Get-RecoveryPolicy($s){
  $cfg=$script:Cfg.autoRecover
  $goal=[Math]::Max(1,[int]$cfg.okChecks)
  $seconds=[Math]::Max(0,[int]$cfg.minBlockSec)
  if((Test-AvailabilityBlock $s) -and [int]$cfg.unavailableOkChecks -ge 2 -and [int]$cfg.unavailableMinBlockSec -gt 0){
    $goal=[int]$cfg.unavailableOkChecks
    $seconds=[int]$cfg.unavailableMinBlockSec
  }
  return @{goal=$goal;seconds=$seconds}
}
function Get-ProbeRetryDelay {
  $delay=[int]$script:Cfg.failClosed.retryAfterSec
  if($delay -lt 1){return 12}
  return [Math]::Max(3,[Math]::Min(30,$delay))
}
function Test-InFlightGrace($s,$job,$age,$limit){
  # Only bridge the active recheck after a single missing Claude result.
  # Never move lastVerified or extend past the one-round hard deadline.
  if(!$job -or $s.failStreak -ne 1 -or $age -le $limit -or
      $age -gt ($limit+[int]$script:Cfg.roundTimeoutSec) -or $s.enforcement -ne 'clear' -or
      $s.firewall.status -ne 'ok' -or $s.lastProblems.Count -or
      $s.verdict -ne 'unknown' -or [string]$s.actionId -ne [string]$job.id){return $false}
  $elapsed=((Get-Date)-$job.start).TotalSeconds
  if($elapsed -lt 0 -or $elapsed -gt $job.limit){return $false}
  $fwAge=Get-AgeSeconds $s.firewall.ts
  if($fwAge -lt -5 -or $fwAge -gt ([int]$script:Cfg.firewallCheckSec+30)){return $false}
  if(!($s.firewall.ipv4 -and $s.firewall.ipv6 -and $s.firewall.udp)){return $false}
  if(@($s.warnings | Where-Object {$_ -notmatch '^(PROBE_FAIL: claude$|COVERAGE:|CLAUDE_RETRY:)'}).Count){return $false}
  if($script:Cfg.dns.enabled -and $s.dns.status -ne 'ok'){return $false}
  if($script:Cfg.webrtc.enabled -and $s.webrtc.status -ne 'protected' -and !(Test-VerifiedReject $s.webrtc)){return $false}
  $good=@($s.probes | Where-Object {$_.ok -and $_.ip -and !$_.fallback})
  return ($good.Count -ge 2 -and @($good.ip | Select-Object -Unique).Count -eq 1)
}
function Get-GuardDecision($s,$v) {
  # Controller only. Multiple HTTP attempts in one worker share one ID.
  if($v.roundId -and $v.roundId -eq $s.lastRoundId){return 'hold'}
  if($v.roundId){$s.lastRoundId=[string]$v.roundId}
  $sameRoute=($s.route -eq $v.route)
  $previousAge=Get-AgeSeconds $s.lastComplete
  $s.lastCheck=$v.ts;$s.lastAttempt=$v.ts;$s.lastComplete=(Get-Date).ToString('o')
  $s.lastProblems=@($v.problems);$s.warnings=@($v.warnings);$s.route=$v.route
  $s.probes=@($v.probes);$s.dns=$v.dns;$s.webrtc=$v.webrtc
  $s.verdict=$v.verdict;$s.criticalOk=[bool]$v.criticalOk
  $names=@($v.probes | Where-Object {$_.ok -and !$_.fallback} | ForEach-Object {$_.name} | Select-Object -Unique)
  $criticalMissing=($names.Count -lt [Math]::Max(2,[int]$script:Cfg.minSuccessfulProbes) -or 'claude' -notin $names)
  foreach($n in $script:Cfg.requiredProbes){if($n -notin $names){$criticalMissing=$true}}
  $age=Get-AgeSeconds $v.ts
  if($s.verdict -eq 'pass'){
    $invalid=(!$v.ok -or !$v.criticalOk -or $criticalMissing -or $age -lt -5 -or $age -gt [int]$script:Cfg.failClosed.staleSec)
    foreach($name in @('dns','webrtc')){
      $policy=$script:Cfg.$name
      if(!$policy.enabled){continue}
      $sample=$v.$name
      $needed=if($name -eq 'dns'){'ok'}else{'protected'}
      $sec=Get-AgeSeconds $sample.ts
      if($name -eq 'dns'){
        $verified=($sample.enabled -eq $true -and $sample.status -eq $needed -and $sample.servers -and !$sample.bad)
      }else{
        $verified=($sample.enabled -eq $true -and $sample.status -eq $needed -and $sample.ip -and
                   $sample.ip -in @($v.probes | Where-Object {$_.ok} | ForEach-Object {$_.ip}))
        if(!$verified){$verified=Test-VerifiedReject $sample}
      }
      if(!$verified -or $sec -lt -5 -or $sec -gt [int]$policy.intervalSec -or ($s.blocked -and $sec -gt ($age+1))){$invalid=$true}
    }
    $addresses=@($v.probes | Where-Object {$_.ok -and $_.ip} | ForEach-Object {$_.ip} | Select-Object -Unique)
    if($addresses.Count -ne 1 -or !(Test-IsPublicIp $addresses[0]) -or
       @($v.probes | Where-Object {$_.ok -and !$_.ip}).Count){$invalid=$true}
    if($invalid){$s.verdict='unknown';$s.warnings+= 'INCOMPLETE: 检测项缺失或过期'}
  }
  if(@($v.problems).Count -gt 0){$s.verdict='fail'}
  $s.lastVerdictOk=($s.verdict -eq 'pass')
  if($v.criticalOk -and !$criticalMissing -and $age -ge -5 -and $age -le [int]$script:Cfg.failClosed.staleSec){$s.lastVerified=$s.lastComplete}
  $allDown=(@($v.problems).Count -eq 1 -and $v.problems[0] -like 'TUNNEL_DOWN*')
  $confirmed=(@($v.problems).Count -gt 0 -and !$allDown)
  $fresh=($age -ge -5 -and $age -le [int]$script:Cfg.failClosed.staleSec)
  $noClaude=(@($v.probes | Where-Object {$_.name -eq 'claude' -and $false.Equals($_.ok) -and !$_.fallback}).Count -gt 0 -and 'claude' -notin $names)
  $loss=($fresh -and !$confirmed -and ($allDown -or $noClaude))
  if(!$sameRoute -or $previousAge -gt [int]$script:Cfg.failClosed.staleSec -or $previousAge -lt -5){$s.failStreak=0}
  $threshold=[Math]::Max(1,[int]$script:Cfg.failClosed.consecutiveFailures)
  if($loss){$s.failStreak=[Math]::Min($threshold,([int]$s.failStreak+1))}else{$s.failStreak=0}
  if(!$s.lastVerdictOk){
    $s.okStreak=0
    if($confirmed){
      # A real leak overrides the short recovery policy, even during an outage.
      if($s.blocked -and (Test-AvailabilityBlock $s)){$s.since=$s.lastComplete}
      if(!$s.manual){$s.reasons=@($v.problems)}
      $s.recoveryGoal=(Get-RecoveryPolicy $s).goal
      if(!$s.blocked -or $s.pendingClear){return 'block'}
      return 'hold'
    }
    if(!$loss -or $s.blocked){return 'hold'}
    if($s.failStreak -lt $threshold){
      $s.warnings+=('CLAUDE_RETRY: Claude 出口未确认，'+(Get-ProbeRetryDelay)+' 秒后独立复检（'+$s.failStreak+'/'+$threshold+'）')
      return 'hold'
    }
    $s.verdict='fail'
    if($allDown){$s.reasons=@($v.problems)}
    else{
      $s.reasons=@('CLAUDE_UNREACHABLE: Claude 出口连续 '+$threshold+' 轮无法验证，已触发保护')
      $s.lastProblems=@($s.reasons)
    }
    $s.recoveryGoal=(Get-RecoveryPolicy $s).goal
    return 'block'
  }
  if(!$s.blocked -or $s.manual){$s.okStreak=0;return 'hold'}
  if(!$s.since){$s.since=$s.lastComplete}
  if((Get-AgeSeconds $s.since) -lt $age){$s.okStreak=0;return 'hold'}
  $s.okStreak=[int]$s.okStreak+1
  $policy=Get-RecoveryPolicy $s
  $s.recoveryGoal=$policy.goal
  if($script:Cfg.autoRecover.enabled -and $s.okStreak -ge $policy.goal -and (Get-AgeSeconds $s.since) -ge $policy.seconds){return 'clear'}
  return 'hold'
}
function Apply-GuardVerdict($v) {
  $s=Get-GuardState
  $prev=$s.verdict
  $decision=Get-GuardDecision $s $v
  if($prev -ne $s.verdict -or $s.blocked -or $s.verdict -ne 'pass' -or $s.warnings.Count){
    $count=@($s.probes | Where-Object {$_.ok}).Count
    $why=@(@($s.warnings)+@($s.lastProblems) | ForEach-Object {($_ -split ':')[0]})
    $probe=@($s.probes | Where-Object {$_.name -eq 'claude'}) | Select-Object -First 1
    $detail=''
    if($probe -and !$probe.ok){
      $detail=' claudeMiss='+$s.failStreak+' tries='+[int]$probe.attempts+' elapsedMs='+[int]$probe.elapsedMs
      if($null -ne $probe.curlExit){$detail+=' curlExit='+[int]$probe.curlExit}
    }
    Write-Log ("CHECK "+$s.verdict+" paths="+$s.route+" probes="+$count+'/'+$s.probes.Count+" okStreak="+$s.okStreak+" "+($why -join ',')+$detail)
  }
  if($decision -eq 'block'){Set-GuardBlock $s $true 'auto'}
  elseif($decision -eq 'clear'){Set-GuardBlock $s $false 'auto'}
  else{Save-GuardState $s}
}


