#requires -Version 5.1
# Deterministic probes, isolated state and mock process/network functions.
$ErrorActionPreference='Stop'
$script:Root=Split-Path -Parent $PSScriptRoot
$script:Cfg=Get-Content -LiteralPath (Join-Path $Root 'config.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$script:Preview=$false
$script:StateDir=Join-Path ([IO.Path]::GetTempPath()) ('ip-guard-test-'+[guid]::NewGuid().ToString('N'))
$script:StateFile=Join-Path $StateDir 'state.json'
$script:HostsPath=Join-Path $StateDir 'test-hosts.txt'
$script:LogFile=Join-Path $StateDir 'test.log'
[void][IO.Directory]::CreateDirectory($StateDir)
. (Join-Path $Root 'checks.ps1')
. (Join-Path $Root 'runtime.ps1')
$script:ProbeSerial=$true
$script:Cfg.notify.enabled=$false
$script:Cfg.panic.disconnectAdapters=$false
$script:Cfg.webrtc.blockOnMismatch=$false
$script:Cfg.dns.enabled=$true;$script:Cfg.webrtc.enabled=$true
$script:Cfg.allowedCountries=@('SG')
$script:Cfg.autoRecover.enabled=$true
$script:Cfg.autoRecover.okChecks=3;$script:Cfg.autoRecover.minBlockSec=120
$script:Cfg.failClosed.consecutiveFailures=2
$script:Cfg.probes=@(
  @{name='claude';kind='trace';url='https://claude.invalid';enabled=$true}
  @{name='other';kind='trace';url='https://other.invalid';enabled=$true}
)
$script:Cfg.minSuccessfulProbes=2;$script:Cfg.requiredProbes=@('claude')
$script:Cfg.probeFallback=@{}
$script:Cfg.domains.anthropic=@('example.invalid');$script:Cfg.domains.openai=@()
$script:mode='pass';$script:total=0
function Assert-IgTest($condition,$title){
  if(!$condition){throw "FAILED $title"}
  $script:total++
}
function Get-SystemProxy {return 'http://127.0.0.1:9999'}
function Stop-GuardProcesses {}
function Invoke-Curl($url){
  if($script:mode -eq 'down' -or ($script:mode -eq 'missing' -and $url -like '*claude*')){return ''}
  if($script:mode -eq 'bad'){return 'ip=999.123.23.45'}
  if($script:mode -eq 'v6'){return 'ip=2001:db8::1'}
  if($script:mode -eq 'mixed' -and $url -like '*other*'){return 'ip=8.8.8.8'}
  return "ip=1.1.1.1"+[char]10+"loc=SG"
}
function Get-Geo($ip){
  if($script:mode -eq 'geo'){return @{cc=''}}
  if($script:mode -eq 'forbidden'){return @{cc='xx'}}
  return @{cc='sg'}
}
function Test-DnsLeak{
  $status=switch($script:mode){'dns'{'unknown'} 'dnsbad'{'leak'} default{'ok'}}
  return @{status=$status;enabled=$true;ts=(Get-Date).ToString('o');bad=@();servers=@('1.1.1.1')}
}
function Test-WebRtc($ips){
  $w=@{status='protected';enabled=$true;ip='1.1.1.1';ts=(Get-Date).ToString('o');note='maps-to-tunnel-exit'}
  if($script:mode -eq 'stun'){$w.status='unknown';$w.note='stun-timeout'}
  if($script:mode -eq 'udp'){$w.status='unknown';$w.note='stun-mismatch';$w.ip='8.8.8.8'}
  return $w
}
try {
  $s=Get-GuardState
  $reject=@{status='blocked';enabled=$true;note='clash-reject';ip='';rejectVerified=$true;firewallVerified=$true}
  Assert-IgTest (Test-VerifiedReject $reject) 'explicit rejection plus firewall'
  foreach($k in 'rejectVerified','firewallVerified','enabled','ip','status','note'){
    $copy=$reject.Clone();$copy[$k]='false'
    Assert-IgTest (!(Test-VerifiedReject $copy)) ('invalid denial evidence '+$k)
  }
  foreach($kind in 'missing','geo','dns','stun','udp'){
    $script:mode=$kind
    $v=Invoke-FullCheck $s -Refresh
    Assert-IgTest ($v.verdict -eq 'unknown' -and !$v.ok) $kind
  }
  foreach($kind in 'bad','mixed','forbidden','dnsbad','v6'){
    $script:mode=$kind
    $v=Invoke-FullCheck $s -Refresh
    Assert-IgTest ($v.verdict -eq 'fail' -and !$v.ok) $kind
  }
  $script:mode='down'
  $v=Invoke-FullCheck $s
  Assert-IgTest ((Get-GuardDecision $s $v) -eq 'hold') 'one failure'
  Assert-IgTest ((Get-GuardDecision $s $v) -eq 'block') 'two failures'
  $s.blocked=$true;$s.since=(Get-Date).AddMinutes(-5).ToString('o')
  $script:mode='missing'
  foreach($i in 1..4){
    $v=Invoke-FullCheck $s
    $v=ConvertFrom-Json -InputObject ($v | ConvertTo-Json -Depth 10)
    Assert-IgTest ((Get-GuardDecision $s $v) -eq 'hold' -and $s.okStreak -eq 0) 'no critical probe'
  }
  $script:mode='pass'
  $v=Invoke-FullCheck $s
  Assert-IgTest ($v.verdict -eq 'pass') 'complete evidence'
  $v.dns.ts=(Get-Date).AddMinutes(-2).ToString('o')
  Assert-IgTest ((Get-GuardDecision $s $v) -eq 'hold' -and $s.okStreak -eq 0) 'cached sample'
  foreach($i in 1..3){
    $v=Invoke-FullCheck $s
    $decision=Get-GuardDecision $s $v
    Assert-IgTest (($decision -eq 'clear') -eq ($i -eq 3)) 'three complete passes'
  }
  $s.manual=$true
  Assert-IgTest ((Get-GuardDecision $s (Invoke-FullCheck $s)) -eq 'hold') 'manual lock'
  $s.manual=$false;$s.okStreak=0
  $s.since=(Get-Date).ToString('o')
  foreach($i in 1..3){$d=Get-GuardDecision $s (Invoke-FullCheck $s)}
  Assert-IgTest ($d -eq 'hold') 'minimum block time'
  Save-GuardState $s
  Save-GuardState $s
  Assert-IgTest ((Get-GuardState).okStreak -eq 3) 'atomic round trip'
  $text='127.0.0.1 localhost'+[Environment]::NewLine
  [IO.File]::WriteAllText($HostsPath,$text)
  Set-GuardBlock $s $true 'test'
  Assert-IgTest ((Get-HostsInfo).valid -and $s.enforcement -eq 'blocked') 'hosts block'
  [IO.File]::AppendAllText($HostsPath,'# user entry')
  Set-GuardBlock $s $false 'test'
  Assert-IgTest ([IO.File]::ReadAllText($HostsPath) -ceq ($text+'# user entry') -and !$s.blocked) 'preserve unrelated'
  [IO.File]::WriteAllText($HostsPath,'# >>> IP-GUARD BEGIN')
  Set-GuardBlock $s $false 'test'
  Assert-IgTest ($s.blocked -and $s.enforcement -eq 'error') 'hosts error never clear'
  $script:mode='udp';$script:Cfg.webrtc.blockOnMismatch=$true
  $s=Get-GuardState
  $s.manual=$false
  $s.webrtc=$null
  $v=Invoke-FullCheck $s
  Assert-IgTest ($v.verdict -eq 'unknown') 'first UDP difference'
  [void](Get-GuardDecision $s $v)
  $v=Invoke-FullCheck $s
  Assert-IgTest ($v.verdict -eq 'fail') 'confirmed UDP difference'
  # Test the real parallel dispatch with a local stub file. No network calls.
  $testScript=[IO.File]::ReadAllText((Join-Path $Root 'checks.ps1'))
  $start=$testScript.IndexOf('function Invoke-Curl(')
  $end=$testScript.IndexOf('function ConvertFrom-Trace(')
  if($start -lt 0 -or $end -lt $start){throw 'invalid fixture'}
  $stub='function Invoke-Curl($url){ if($script:Proxy -ne "http://127.0.0.1:9999"){throw "lost proxy"}; return "ip=1.1.1.1" }'
  [IO.File]::WriteAllText((Join-Path $StateDir 'checks.ps1'),$testScript.Substring(0,$start)+$stub+[Environment]::NewLine+$testScript.Substring($end),[Text.UTF8Encoding]::new($true))
  $script:Root=$StateDir
  $script:ProbeSerial=$false
  $script:Proxy='http://127.0.0.1:9999'
  $script:Route='proxy'
  $reports=@(Invoke-ExitGroup @('claude') $false 5)
  Assert-IgTest ($reports.Count -eq 2) 'parallel probe count'
  Assert-IgTest (@($reports | Where-Object {$_.path -eq 'proxy' -and $_.ok}).Count -eq 2) 'retain selected proxy in workers'
  Write-Host ("Guard tests passed: "+$script:total)
}finally{
  foreach($file in @('state.json','hosts.backup','test-hosts.txt','test.log','checks.ps1')){
    $path=Join-Path $StateDir $file
    if([IO.File]::Exists($path)){[IO.File]::Delete($path)}
  }
  [IO.Directory]::Delete($StateDir,$false)
}

