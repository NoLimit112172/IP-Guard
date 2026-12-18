#requires -Version 5.1
[CmdletBinding()]
param(
  [switch]$Once,[switch]$Status,[switch]$Block,[switch]$Unblock,[string]$Simulate='',
  [switch]$DryRun,[switch]$NoKill,[switch]$Toast,[string]$Title='IP-Guard',[string]$Text='',
  [string]$KillNames='',[string]$HostsPath='',[string]$StateDir='',[int]$LoopSeconds=0,
  [switch]$SelfTest,[string]$OnceJson='',[switch]$Worker,[switch]$Refresh
)
$ErrorActionPreference='Stop'
$script:Root=$PSScriptRoot
$script:Preview=($DryRun -or $Simulate -or $SelfTest -or $Once -or $OnceJson -or $Status)
$script:Cfg=Get-Content -Raw -LiteralPath (Join-Path $Root 'config.json') -Encoding UTF8 | ConvertFrom-Json
if(!$StateDir){$StateDir=Join-Path $Root 'state'}
if(!$HostsPath){$HostsPath=Join-Path $env:windir 'System32\drivers\etc\hosts'}
$script:StateFile=Join-Path $StateDir 'state.json'
$script:LogFile=Join-Path $StateDir 'guard.log'
$script:Heartbeat=Join-Path $StateDir 'heartbeat.json'
$script:AuditFile=Join-Path $StateDir 'firewall.json'
. (Join-Path $Root 'checks.ps1')
. (Join-Path $Root 'runtime.ps1')

if($SelfTest){
  & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $Root 'tests\guard.test.ps1')
  exit $LASTEXITCODE
}
if($DryRun -or $Simulate){
  $s=Get-GuardState
  $v=New-UnknownVerdict '演练'
  $v.verdict='fail';$v.problems=@('SIMULATED')
  $d=Get-GuardDecision $s $v
  if($Unblock){$d='clear'}
  Write-Host ('[DRY RUN] '+$d+' | 仅内存演练，未更改 hosts、状态、进程或网卡。')
  exit 0
}
if($Toast){
  $msg=switch ($Text) {
    'blocked' {'已写入 Claude 域名封禁。请查看守护面板。'}
    'clear' {'已核对 hosts，封禁已解除。'}
    'error' {'执行未完成，请查看守护日志。'}
    default {'请查看守护面板。'}
  }
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing
  $ni=[Windows.Forms.NotifyIcon]::new()
  try{$ni.Icon=[Drawing.SystemIcons]::Warning;$ni.Visible=$true;$ni.ShowBalloonTip(4000,'IP-Guard',$msg,[Windows.Forms.ToolTipIcon]::Warning);Start-Sleep -Seconds 4}finally{$ni.Dispose()}
  exit 0
}
if($Status){
  $s=Get-GuardState
  $beat=Read-GuardJson $Heartbeat
  $alive=((Get-AgeSeconds $beat.ts) -le 15 -and (Get-AgeSeconds $beat.ts) -ge -5)
  [pscustomobject]@{守护心跳=$alive;最后检测=$s.lastCheck;判定=$s.verdict;已熔断=$s.blocked;执行=$s.enforcement;执行异常=$s.enforcementError;连续通过=$s.okStreak;防火墙=$s.firewall.note;告警=($s.warnings -join ' | ');问题=($s.lastProblems -join ' | ')} | Format-List
  exit 0
}
if($Once -or $OnceJson) {
  if($OnceJson){
    $dest=[IO.Path]::GetFullPath($OnceJson)
    if($dest -eq [IO.Path]::GetFullPath($script:StateFile) -or $dest -eq [IO.Path]::GetFullPath($script:HostsPath)){throw '检测输出与受保护文件冲突'}
    if($Worker){$script:EvidenceFile=$dest}
  }
  try{$v=Invoke-FullCheck (Get-GuardState) -Refresh:($Refresh -or !$Worker)}
  catch{
    if($script:SavedEvidence){$v=$script:SavedEvidence}
    else{$v=New-UnknownVerdict ('CHECK_ERROR: 检测失败，位置 '+$_.InvocationInfo.ScriptLineNumber+' '+$_.Exception.GetType().Name)}
  }
  if($OnceJson){
    Write-GuardJson $dest $v
  }
  if(!$Worker){
    foreach($p in $v.probes){Write-Host ('{0,-12} {1,-15} {2} {3}' -f $p.name,$p.ip,$p.loc,$p.path)}
    Write-Host ('DNS '+$v.dns.status+' / Node STUN '+$v.webrtc.status+' '+$v.webrtc.note)
    foreach($w in @($v.warnings)+@($v.problems)){Write-Host $w}
    Write-Host ('单次检测 '+$v.verdict+'，未执行熔断或解封。')
  }
  if($v.verdict -eq 'pass'){exit 0}
  if($v.verdict -eq 'fail'){exit 1}
  exit 2
}
if($Worker){throw 'Worker requires OnceJson'}
if(!(Test-Path -LiteralPath $StateDir)){New-Item -ItemType Directory -Path $StateDir -Force | Out-Null}
$hash=[Security.Cryptography.SHA256]::Create()
$key=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant()))).Replace('-','').Substring(0,16)
$hash.Dispose()
$script:Lock=[Threading.Mutex]::new($false,'Local\ipguard-state-'+$key)
function Invoke-Locked([scriptblock]$fn){
  try{$own=$script:Lock.WaitOne(7000)}catch [Threading.AbandonedMutexException]{$own=$true}
  if(!$own){throw '守护状态忙'}
  try{& $fn}finally{$script:Lock.ReleaseMutex()}
}
if($Block -or $Unblock){
  if($Block -and $Unblock){throw '操作冲突'}
  Invoke-Locked {
    $s=Get-GuardState
    $s.manual=[bool]$Block;$s.okStreak=0;$s.failStreak=0
    $s.verdict='unknown';$s.lastVerdictOk=$false
    $s.actionId=[guid]::NewGuid().ToString('N')
    if($Block){$s.reasons=@('MANUAL');$s.since=(Get-Date).ToString('o')}
    Set-GuardBlock $s ([bool]$Block) 'manual'
    if($s.enforcement -eq 'error'){throw $s.enforcementError}
  }
  exit 0
}
function Get-NetworkKey {
  $proxy=try{Get-SystemProxy}catch{'invalid'}
  $parts=@($proxy)
  foreach($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){
    if($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -eq 'Loopback'){continue}
    $ip=$nic.GetIPProperties()
    $parts+=$nic.Id
    foreach($list in @($ip.UnicastAddresses)+@($ip.GatewayAddresses)){$parts+=$list.Address.ToString()}
    foreach($server in $ip.DnsAddresses){$parts+=$server.ToString()}
  }
  return (($parts | Sort-Object) -join '|')
}
function Start-GuardJob([string]$kind,[bool]$force){
  $name=$kind+'-'+[guid]::NewGuid().ToString('N')+'.json'
  $out=Join-Path $StateDir $name
  $argsText='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'
  $id=''
  if($kind -eq 'probe'){
    $id=(Get-GuardState).actionId
    $argsText+=$Root+'\guard.ps1" -Worker -StateDir "'+$StateDir+'" -OnceJson "'+$out+'"'
    if($force){$argsText+=' -Refresh'}
    $limit=[Math]::Max(10,[int]$script:Cfg.roundTimeoutSec)
  }else{
    $argsText+=$Root+'\firewall-audit.ps1" -OutFile "'+$out+'"'
    $limit=25
  }
  $p=Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList $argsText -WindowStyle Hidden -PassThru
  return @{kind=$kind;p=$p;out=$out;start=(Get-Date);limit=$limit;id=$id}
}
function Stop-GuardJob($job){
  if(!$job){return}
  try{if(!$job.p.HasExited){$job.p.Kill();[void]$job.p.WaitForExit(500)}}catch{}
  $job.p.Dispose()
  if([IO.File]::Exists($job.out)){[IO.File]::Delete($job.out)}
}
function Test-JobDone($job){
  if(!$job){return $false}
  if($job.p.HasExited -or ((Get-Date)-$job.start).TotalSeconds -ge $job.limit){return $true}
  # A worker may already have confirmed a leak while slow requests are being disposed.
  if($job.kind -eq 'probe' -and [IO.File]::Exists($job.out)){
    try{$early=Read-GuardJson $job.out;return ($early.urgent -eq $true -and $early.verdict -eq 'fail')}catch{}
  }
  return $false
}
function Read-JobAnswer($job) {
  try{
    if($job.p.HasExited){return Read-GuardJson $job.out}
    if($job.kind -eq 'probe'){
      $evidence=Read-GuardJson $job.out
      if($evidence.verdict -in @('unknown','fail')){return $evidence}
    }
  }catch{}
  finally{Stop-GuardJob $job}
}
function Update-Watchdog {
  $s=Get-GuardState
  $now=Get-Date
  $recheck=($now -ge $script:NextReconcile)
  if($recheck){
    $script:NextReconcile=$now.AddSeconds(15)
    if($s.blocked){
      # Never complete a stale, failed auto-clear without a new passing round.
      if($s.pendingClear){$s.pendingClear=$false;$s.okStreak=0}
      $was=$s.enforcement
      Sync-Enforcement $s $true 'retry'
      if($s.enforcement -ne $was -or $s.enforcement -eq 'error'){Save-GuardState $s}
    }else{
      try{
        $info=Get-HostsInfo
        if($info.present){
          $s.reasons=@('ORPHAN_HOSTS');$s.okStreak=0
          Set-GuardBlock $s $true 'reconcile'
        }elseif($s.enforcement -ne 'clear'){$s.enforcement='clear';$s.enforcementError='';Save-GuardState $s}
      }catch{$s.enforcement='error';$s.enforcementError=$_.Exception.Message;Save-GuardState $s}
    }
  }
  if($s.blocked){
    if(!$recheck){
      try{Stop-GuardProcesses}catch{$s.enforcement='error';$s.enforcementError=$_.Exception.Message;Save-GuardState $s}
    }
  }elseif($script:Cfg.failClosed.enabled -and $script:Cfg.block.killOnStale){
    $limit=[int]$script:Cfg.failClosed.staleSec
    $age=Get-AgeSeconds $s.lastVerified
    if(($now-$script:Started).TotalSeconds -gt $limit -and ($age -gt $limit -or $age -lt -5)){
      if(Test-InFlightGrace $s $script:probe $age $limit){return}
      $s.reasons=@('STALE: 关键出口长时间未完成验证')
      $s.okStreak=0;$s.verdict='unknown';$s.lastVerdictOk=$false
      Set-GuardBlock $s $true 'stale'
    }
  }
}
$script:Started=Get-Date
$script:NextReconcile=[datetime]::MinValue
$poll=[Math]::Max(1,[int]$script:Cfg.killPollSec)
$interval=[Math]::Max(10,[int]$script:Cfg.checkIntervalSec)
if($LoopSeconds -gt 0){$interval=$LoopSeconds}
$single=[Threading.Mutex]::new($false,'Local\ipguard-controller-'+$key)
try{$owns=$single.WaitOne(0)}catch [Threading.AbandonedMutexException]{$owns=$true}
if(!$owns){exit 0}
$probe=$null;$audit=$null;$nextProbe=$script:Started;$nextAudit=$script:Started
$lastTick=$script:Started;$net='';$force=$true
try{
  Write-Log 'IP-Guard 2.2.0 启动'
  Invoke-Locked {
    $s=Get-GuardState
    $s.okStreak=0;$s.failStreak=0;$s.verdict='unknown';$s.lastVerdictOk=$false
    $s.firewall=@{status='unknown';note='等待本轮核验'}
    Save-GuardState $s
  }
  while($true){
    $now=Get-Date
    Write-GuardJson $script:Heartbeat @{ts=$now.ToString('o');startedAt=$script:Started.ToString('o');pid=$PID;version='2.2.0'}
    $newNet=try{Get-NetworkKey}catch{'unavailable'}
    if(($net -and $newNet -ne $net) -or ($now-$lastTick).TotalSeconds -gt 15 -or $now -lt $lastTick){
      Write-Log '网络发生变化或系统唤醒，丢弃旧采样并复检' 'WARN'
      Stop-GuardJob $probe;$probe=$null;$force=$true;$nextProbe=$now.AddSeconds(2);$nextAudit=$now
      Invoke-Locked {
        $s=Get-GuardState;$s.verdict='unknown';$s.warnings=@('NETWORK_CHANGED: 等待新网络复检')
        $s.lastVerdictOk=$false;$s.okStreak=0;$s.failStreak=0;$s.webrtc=$null;$s.dns=$null
        Save-GuardState $s
      }
    }
    $net=$newNet;$lastTick=$now
    if(Test-JobDone $audit){
      $fw=Read-JobAnswer $audit;$audit=$null
      if(!$fw -or !$fw.status){$fw=@{status='unknown';note='防火墙核验超时或失败';ts=$now.ToString('o')}}
      Write-GuardJson $script:AuditFile $fw
      Invoke-Locked {$s=Get-GuardState;$s.firewall=$fw;Save-GuardState $s}
    }
    if(Test-JobDone $probe){
      $job=$probe;$probe=$null
      $wasBlocked=(Get-GuardState).blocked
      $result=Read-JobAnswer $job
      if(!$result -or $result.verdict -notin @('pass','unknown','fail')){$result=New-UnknownVerdict 'PROBE_TIMEOUT: 整轮超时或探测进程退出'}
      Invoke-Locked {
        if([string](Get-GuardState).actionId -eq [string]$job.id){Apply-GuardVerdict $result}
        else{Write-Log '保护状态已变化，忽略早先启动的检测结果'}
      }
      # Count independent rounds only. A retry does not extend lastVerified.
      $post=Get-GuardState
      if(!$post.blocked -and $post.failStreak -eq 1){
        $nextProbe=(Get-Date).AddSeconds((Get-ProbeRetryDelay))
      }elseif($post.blocked -and !$post.manual -and $script:Cfg.autoRecover.enabled){
        $policy=Get-RecoveryPolicy $post
        if(!$wasBlocked -or ($post.lastVerdictOk -and $post.okStreak -gt 0)){
          $delay=4
          if($post.okStreak -ge $policy.goal){
            $delay=[Math]::Min([double]$interval,[Math]::Max(2.0,($policy.seconds-(Get-AgeSeconds $post.since))))
          }
          $nextProbe=(Get-Date).AddSeconds($delay)
        }elseif(Test-AvailabilityBlock $post){
          $nextProbe=(Get-Date).AddSeconds([Math]::Min($interval,20))
        }
      }elseif(!$post.blocked -and ($wasBlocked -or @($post.probes | Where-Object {$_.recovery}).Count)){
        $nextProbe=(Get-Date).AddSeconds(3);$force=$true
      }
    }
    Invoke-Locked {Update-Watchdog}
    if(!$audit -and $now -ge $nextAudit){
      $nextAudit=$now.AddSeconds([Math]::Max(60,[int]$script:Cfg.firewallCheckSec))
      $audit=Start-GuardJob 'audit' $false
    }
    if(!$probe -and $now -ge $nextProbe){
      $nextProbe=$now.AddSeconds($interval)
      $probe=Start-GuardJob 'probe' $force;$force=$false
    }
    Start-Sleep -Seconds $poll
  }
}finally{
  Stop-GuardJob $probe;Stop-GuardJob $audit
  $single.ReleaseMutex();$single.Dispose();$script:Lock.Dispose()
}
